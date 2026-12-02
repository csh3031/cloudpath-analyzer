"""One-shot, in-process synthetic execution admission and audit consistency.

Not authentication, durable anti-replay, live cancellation, an AWS adapter, or
an OS boundary. The inputs and clock are hypothetical; direct mock APIs remain
available for unit testing. No network, credentials, filesystem or callbacks.
"""
import threading
from scripts.collector_plan import (PlanError, _require, _shape, validate_plan,
                                    check_mock_candidate)
from scripts.collector_mock_pipeline import simulate_projected, MAX_RUN_NODES
from scripts.collector_mock_run import MAX_PAGE_MS
from scripts.collector_mock_projection import MAX_PROJECTED_NODES, MAX_ROWS

_TERMINAL = frozenset(('DENIED', 'ERROR', 'MOCK_TIMEOUT', 'MOCK_EXPIRED', 'PROJECTION_REJECTED'))
_STOPS = frozenset(('INCOMPLETE_FIXTURE', 'CANCELLED_OR_INVALID',
    'APPROVAL_EXPIRED_OR_INVALID', 'BUDGET_EXHAUSTED_OR_INVALID')) | (_TERMINAL - {'PROJECTION_REJECTED'})
_PROJECTION_STOPS = frozenset(('DUPLICATE_RESPONSE_KEY', 'INVALID_RESPONSE_JSON',
    'INVALID_RESPONSE_SIZE', 'INVALID_RESPONSE_VALUE', 'RESPONSE_SCOPE_MISMATCH',
    'UNREVIEWED_RESPONSE_FIELD', 'RESPONSE_NODE_LIMIT', 'INVALID_RESPONSE_ARRAY',
    'INVALID_RESPONSE_OBJECT', 'MISSING_RESPONSE_GROUP', 'UNEXPECTED_RESPONSE_GROUP',
    'INVALID_RESPONSE_TOKEN', 'RESPONSE_SCOPE_MISSING', 'CONTINUATION_MISMATCH',
    'MISSING_RESOURCE_ID', 'DUPLICATE_RESOURCE_ID', 'REPEATED_CONTINUATION',
    'PIPELINE_NODE_LIMIT', 'SURPLUS_PAGE'))


def verify_mock_audit(plan, receipt, identity, start, audit):
    """Check structural/order/budget consistency without private rows or tokens.

    No claim that a consistent trace is authentic, complete independent evidence,
    or proof of actual execution. A forged but consistent trace may pass.
    """
    p = validate_plan(plan)
    check_mock_candidate(p, receipt, identity, start, cancelled=False,
                         attempts_used=0, operation=p['operations'][0])
    def require(ok):
        _require(ok, 'MOCK_AUDIT_INCONSISTENT')
    _shape(audit, frozenset(('mode','attempts','events','results','stop','actual_dispatch',
                             'security_measurements')), 'MOCK_AUDIT_INCONSISTENT')
    require(audit['mode'] == 'MOCK_ONLY' and audit['actual_dispatch'] is False
            and audit['security_measurements'] == 'NOT_PERFORMED')
    events = audit['events']; results = audit['results']; stop = audit['stop']
    require(type(events) is list and type(audit['attempts']) is int
            and len(events) == audit['attempts'] <= p['max_attempts'])
    require(type(results) is dict and set(results) == set(p['operations']))
    require(stop is None or type(stop) is str and stop in _STOPS | _PROJECTION_STOPS)
    expected = dict.fromkeys(p['operations'], 'UNKNOWN')
    pos = elapsed = nodes = 0; last = None
    limit = (p['expires_at'] - start)*1000
    for i, e in enumerate(events, 1):
        require(type(e) is dict and pos < len(p['operations']) and last not in _TERMINAL)
        basic = {'attempt','operation','elapsed_ms','outcome'}
        outcome = e.get('outcome')
        require(type(outcome) is str and outcome in _TERMINAL | {'MORE','DONE'})
        extra = {'rows','discarded_fields','projected_nodes','continuation_present'} if outcome in ('MORE','DONE') else {'reason'} if outcome == 'PROJECTION_REJECTED' else set()
        require(set(e) == basic | extra)
        require(type(e['attempt']) is int and e['attempt'] == i and e['operation'] == p['operations'][pos])
        t = e['elapsed_ms']
        require(type(t) is int and elapsed <= t <= elapsed+MAX_PAGE_MS+1)
        require(start + (elapsed+999)//1000 < p['expires_at'])
        delta = t-elapsed; elapsed = t
        if outcome == 'MOCK_TIMEOUT':
            require(delta > MAX_PAGE_MS)
        elif outcome == 'MOCK_EXPIRED':
            require(delta <= MAX_PAGE_MS and t >= limit)
        else:
            require(delta <= MAX_PAGE_MS and t < limit)
        if outcome in ('MORE','DONE'):
            require(all(type(e[k]) is int and e[k] >= 0 for k in ('rows','discarded_fields','projected_nodes'))
                    and e['projected_nodes'] <= MAX_PROJECTED_NODES and e['rows'] <= MAX_ROWS
                    and e['continuation_present'] is (outcome == 'MORE'))
            nodes += e['projected_nodes']
            require(nodes <= MAX_RUN_NODES)
        if outcome == 'DONE':
            expected[p['operations'][pos]] = 'MOCK_COMPLETE'; pos += 1
        if outcome == 'PROJECTION_REJECTED':
            require(type(e['reason']) is str and e['reason'] in _PROJECTION_STOPS and stop == e['reason'])
        elif outcome in _TERMINAL:
            require(stop == outcome)
        last = outcome
    require(results == expected)
    if pos == len(p['operations']):
        require(stop is None)
    elif last not in _TERMINAL:
        require(stop in ('INCOMPLETE_FIXTURE','CANCELLED_OR_INVALID',
                         'APPROVAL_EXPIRED_OR_INVALID','BUDGET_EXHAUSTED_OR_INVALID'))
        if stop == 'BUDGET_EXHAUSTED_OR_INVALID':
            require(len(events) == p['max_attempts'])
        if stop == 'APPROVAL_EXPIRED_OR_INVALID':
            require(start+(elapsed+999)//1000 >= p['expires_at'])
    return {'mode':'MOCK_ONLY','status':'CONSISTENT_MOCK_AUDIT',
            'attempts':len(events),'actual_dispatch':False,
            'security_measurements':'NOT_PERFORMED'}


class MockAdmission:
    """Single use of one local object, including failed runs. Not durable replay protection.

    Cancel before start only. In-flight cancellation remains a synthetic fixture
    property handled by the existing pipeline. Never accepts an executable adapter.
    """
    def __init__(self, plan, receipt, identity, start):
        p = validate_plan(plan)
        check_mock_candidate(p, receipt, identity, start, cancelled=False,
                             attempts_used=0, operation=p['operations'][0])
        self._plan = p
        self._receipt = dict(receipt)
        self._identity = dict(identity)
        self._start = start
        self._lock = threading.Lock()
        self._state = 'READY'

    def status(self):
        with self._lock:
            return self._state

    def cancel_before_start(self):
        with self._lock:
            _require(self._state == 'READY', 'MOCK_JOB_NOT_READY')
            self._state = 'CANCELLED'

    def run(self, fixtures):
        with self._lock:
            _require(self._state == 'READY', 'MOCK_JOB_NOT_READY')
            self._state = 'RUNNING'
        try:
            result = simulate_projected(self._plan, self._receipt, self._identity, self._start, fixtures)
            verify_mock_audit(self._plan, self._receipt, self._identity, self._start, result['mock_audit'])
        except BaseException:
            with self._lock:
                self._state = 'FAILED'
            raise
        with self._lock:
            self._state = 'FINISHED'
        return result
