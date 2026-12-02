"""Synthetic-only ledger orchestration; never a live launcher or OS boundary.

Claim before work, return aggregate audit only after durable terminal recording.
Trusted caller and local root; inputs and time are synthetic. A failed or
ambiguous commit is not retried. Existing direct mock APIs remain test helpers.
"""
from scripts.collector_plan import PlanError, _epoch, _require
from scripts.collector_mock_ledger import transition, _context, _digest
from scripts.collector_mock_admission import MockAdmission, verify_mock_audit


def execute_mock_once(root, plan, receipt, identity, start, fixtures):
    """Consume one registered synthetic receipt, then run bounded fixture data.

    FINISHED means a consistent audit was committed, not all operations succeeded.
    In-memory private projection is never returned or persisted by this wrapper.
    No executable adapter, real clock, credentials, subprocess or network.
    No automatic retry/recovery after storage errors, interruption or ambiguity.
    """
    p, r, i, _ = _context(plan, receipt, identity)
    transition(root, p, r, i, start, 'CLAIM')
    try:
        result = MockAdmission(p, r, i, start).run(fixtures)
        audit = result['mock_audit']
        verify_mock_audit(p, r, i, start, audit)
        elapsed = audit['events'][-1]['elapsed_ms'] if audit['events'] else 0
        finish = start + (elapsed + 999) // 1000
        _require(_epoch(finish), 'MOCK_LEDGER_FINISH_TIME_INVALID')
        digest = _digest(audit)
        complete = all(v == 'MOCK_COMPLETE' for v in audit['results'].values())
    except BaseException as exc:
        # A failure during work consumes the claim even if ABANDON fails.
        # Never try to undo the claim or expose an uncommitted result.
        try:
            transition(root, p, r, i, start, 'ABANDON')
        except Exception:
            if isinstance(exc, Exception):
                raise PlanError('MOCK_LEDGER_TERMINAL_UNCERTAIN') from None
            raise exc from None
        if isinstance(exc, Exception):
            raise PlanError('MOCK_LEDGER_WORK_FAILED') from None
        raise
    try:
        record = transition(root, p, r, i, finish, 'FINISH', audit=audit)
        _require(record['state'] == 'FINISHED' and record['audit_sha256'] == digest,
                 'MOCK_LEDGER_TERMINAL_UNCERTAIN')
    except Exception:
        # The record may have been written before a failed fsync. Do not
        # append an alternative terminal state or retry this receipt.
        raise PlanError('MOCK_LEDGER_TERMINAL_UNCERTAIN') from None
    return dict(schema='cloudpath-mock-ledger-execution-v1', mode='MOCK_ONLY',
                status='MOCK_COMPLETE' if complete else 'MOCK_STOPPED',
                ledger_state='FINISHED', audit_sha256=digest,
                attempts=audit['attempts'], results=dict(audit['results']),
                stop=audit['stop'], actual_dispatch=False, live_admission='DENIED',
                security_measurements='NOT_PERFORMED', product_gate='OPEN')
