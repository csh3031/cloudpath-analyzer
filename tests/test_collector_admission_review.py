import copy
import pytest
from scripts import collector_admission_review as r
from scripts.collector_plan import SCHEMA, plan_digest, record_mock_approval
import test_collector_counter_evidence as c
import test_collector_syscall_evidence as s


@pytest.fixture
def request_args(monkeypatch):
    p = dict(schema=SCHEMA, mode='MOCK_ONLY', partition='aws', account='000000000000',
             region='us-east-1', vpc_id='vpc-00000000', operations=['describe-vpcs'],
             max_attempts=2, expires_at=1100)
    a = record_mock_approval(p, plan_digest(p), 1000)
    i = {k: p[k] for k in ('mode', 'account', 'partition', 'region')}
    cb, sb = c.pack(), s.pack(*s.fixture())
    # Only tests use fixture pins. Runtime pins are historical WSL bytes.
    monkeypatch.setattr(r, '_COUNTER_REPORT', r.counter.sha(cb))
    monkeypatch.setattr(r, '_SYSCALL_REPORT', r.counter.sha(sb))
    return dict(plan=p, receipt=a, identity=i, now=1001, cancelled=False,
                attempts_used=0, operation='describe-vpcs', counter_report=cb,
                syscall_report=sb)


def denied(out):
    assert out['actual_dispatch'] is False
    assert out['live_admission'] == 'DENIED' and out['product_gate'] == 'OPEN'
    assert tuple(out['open_requirements']) == r._OPEN


def test_complete_review_never_admits(request_args):
    out = r.review(**request_args); denied(out)
    assert out['status'] == 'MOCK_REVIEW_COMPLETE'
    assert out['counter'] == out['syscall'] == 'HISTORICAL_CONSISTENT_ONLY'
    assert out['reason'] == 'LIVE_REQUIREMENTS_OPEN'


@pytest.mark.parametrize('key,value', [('now',1100),('now',999),('now',True),('cancelled',True),
    ('cancelled',0),('attempts_used',2),('attempts_used',-1),('attempts_used',False),
    ('operation','describe-subnets'),('operation',None),('plan',None),('receipt',None),('identity',None)])
def test_bad_candidate(request_args,key,value):
    request_args[key] = value
    out = r.review(**request_args); denied(out)
    assert out['reason'] == 'MOCK_CANDIDATE_REJECTED' and out['counter'] == out['syscall'] == 'NOT_VERIFIED'


@pytest.mark.parametrize('key,value', [('mode','LIVE'),('account','111111111111'),
    ('region','us-west-2'),('partition','aws-cn'),('vpc_id','vpc-11111111')])
def test_changed_plan(request_args,key,value):
    request_args['plan'][key] = value
    out = r.review(**request_args); denied(out); assert out['status'] == 'REVIEW_BLOCKED'


@pytest.mark.parametrize('key,value', [('counter_report',b''),('counter_report',None),
    ('counter_report',b'bad'),('counter_report',b'x'*65537),('counter_report','secret-canary'),
    ('syscall_report',b''),('syscall_report',None),('syscall_report',b'bad'),
    ('syscall_report',b'x'*65537),('syscall_report','secret-canary')])
def test_missing_or_wrong_bytes(request_args,key,value):
    request_args[key] = value
    out = r.review(**request_args); denied(out)
    assert out['reason'] == 'HISTORICAL_EVIDENCE_NOT_VERIFIED'
    assert 'secret-canary' not in repr(out)


@pytest.mark.parametrize('which',['counter','syscall'])
def test_pinned_bytes_still_require_semantic_validation(request_args,monkeypatch,which):
    field = which+'_report'; request_args[field] = b'not a report'
    monkeypatch.setattr(r, '_'+which.upper()+'_REPORT', r.counter.sha(request_args[field]))
    out = r.review(**request_args); denied(out); assert out[which] == 'NOT_VERIFIED'


def test_report_swap(request_args):
    request_args['counter_report'],request_args['syscall_report'] = request_args['syscall_report'],request_args['counter_report']
    out = r.review(**request_args); denied(out); assert out['counter'] == out['syscall'] == 'NOT_VERIFIED'


def test_review_does_not_mutate_inputs(request_args):
    before = copy.deepcopy(request_args); out = r.review(**request_args); denied(out)
    assert request_args == before
    out['open_requirements'].clear(); denied(r.review(**request_args))


def test_no_sensitive_fields_returned(request_args):
    out = r.review(**request_args); denied(out)
    for secret in ('000000000000','us-east-1','vpc-00000000',request_args['receipt']['plan_sha256']):
        assert secret not in repr(out)
