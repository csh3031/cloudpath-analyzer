import concurrent.futures

from test_collector_approval_authority import authority, call, pytestmark

BOUND = 'a' * 64


def test_only_consumed_bound_job_can_report_active(authority):
    assert call(authority, 'worker', 'CHECK_ACTIVE', BOUND) == 'DENIED'
    assert call(authority, 'operator', 'ISSUE', BOUND) == 'READY'
    assert call(authority, 'worker', 'CHECK_ACTIVE', BOUND) == 'DENIED'
    assert call(authority, 'worker', 'CONSUME', BOUND) == 'CONSUMED'
    assert call(authority, 'worker', 'CHECK_ACTIVE', BOUND) == 'ACTIVE'
    assert call(authority, 'worker', 'CHECK_ACTIVE', BOUND) == 'ACTIVE'
    assert call(authority, 'worker', 'CONSUME', BOUND) == 'DENIED'


def test_only_operator_can_cancel_consumed_job(authority):
    assert call(authority, 'operator', 'ISSUE', BOUND) == 'READY'
    assert call(authority, 'operator', 'CANCEL', BOUND) == 'DENIED'
    assert call(authority, 'worker', 'CONSUME', BOUND) == 'CONSUMED'
    assert call(authority, 'operator', 'REVOKE', BOUND) == 'DENIED'
    for role in ('worker', 'analyzer'):
        assert call(authority, role, 'CANCEL', BOUND) == 'DENIED'
    assert call(authority, 'analyzer', 'CHECK_ACTIVE', BOUND) == 'DENIED'
    assert call(authority, 'operator', 'CANCEL', BOUND) == 'REVOKED'
    for action, role in [('CHECK_ACTIVE','worker'),('CONSUME','worker'),('ISSUE','operator'),('CANCEL','operator')]:
        assert call(authority, role, action, BOUND) == 'DENIED'


def test_legacy_job_does_not_gain_new_actions(authority):
    assert call(authority, 'operator', 'ISSUE') == 'READY'
    assert call(authority, 'worker', 'CONSUME') == 'CONSUMED'
    assert call(authority, 'worker', 'CHECK_ACTIVE') == 'DENIED'
    assert call(authority, 'operator', 'CANCEL') == 'DENIED'


def test_cancel_remains_terminal_during_concurrent_checks(authority):
    assert call(authority, 'operator', 'ISSUE', BOUND) == 'READY'
    assert call(authority, 'worker', 'CONSUME', BOUND) == 'CONSUMED'
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        observation = pool.submit(call, authority, 'worker', 'CHECK_ACTIVE', BOUND)
        cancellation = pool.submit(call, authority, 'operator', 'CANCEL', BOUND)
        assert cancellation.result() == 'REVOKED'
        assert observation.result() in ('ACTIVE', 'DENIED')
    assert call(authority, 'worker', 'CHECK_ACTIVE', BOUND) == 'DENIED'
