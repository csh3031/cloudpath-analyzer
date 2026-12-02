"""Deterministic offline fixture runner, not an adapter or live authorization.
No IO, clocks, network, subprocess, credentials, callbacks or raw response storage.
The fixture represents hypothetical pages, never actual AWS responses.
"""
from scripts.collector_plan import (PlanError, validate_plan, plan_digest,
                                    check_mock_candidate, _require, _shape)

OUTCOMES = ('MORE', 'DONE', 'DENIED', 'ERROR')
MAX_PAGE_MS = 120_000  # synthetic per-page limit, not a real timeout


def simulate(plan, receipt, identity, start, fixtures):
    """One bounded simulation. Invalid fixture structure raises fixed PlanError.

    A MORE page requires another attempt; every simulated attempt consumes budget.
    Only complete operations have MOCK_COMPLETE evidence; all others are UNKNOWN.
    No actual dispatch and no payloads, identifiers, tokens or exception text logged.
    """
    p = validate_plan(plan)
    _require(type(fixtures) is dict and len(fixtures) <= len(p['operations'])
             and all(type(k) is str and k in p['operations'] for k in fixtures), 'INVALID_FIXTURES')
    for pages in fixtures.values():
        _require(type(pages) is list and len(pages) <= p['max_attempts'], 'INVALID_FIXTURES')
        for page in pages:
            _shape(page, frozenset(('outcome', 'elapsed_ms', 'cancelled')), 'INVALID_FIXTURE_PAGE')
            _require(type(page['outcome']) is str and page['outcome'] in OUTCOMES
                     and type(page['elapsed_ms']) is int and 0 <= page['elapsed_ms'] <= MAX_PAGE_MS + 1
                     and type(page['cancelled']) is bool, 'INVALID_FIXTURE_PAGE')
    # Validate consent even when no pages have been supplied.
    check_mock_candidate(p, receipt, identity, start, cancelled=False,
                         attempts_used=0, operation=p['operations'][0])
    attempts = 0
    elapsed = 0
    events = []
    results = {op: 'UNKNOWN' for op in p['operations']}
    stop = None
    for op in p['operations']:
        pages = fixtures.get(op, [])
        for page in pages:
            try:
                # Ceiling avoids permitting an attempt beyond the synthetic deadline.
                check_mock_candidate(p, receipt, identity, start + (elapsed + 999)//1000,
                                     cancelled=page['cancelled'], attempts_used=attempts, operation=op)
            except PlanError as exc:
                stop = str(exc)
                break
            attempts += 1
            elapsed += page['elapsed_ms']
            outcome = page['outcome']
            if page['elapsed_ms'] > MAX_PAGE_MS:
                outcome = 'MOCK_TIMEOUT'
            elif elapsed >= (p['expires_at'] - start)*1000:
                outcome = 'MOCK_EXPIRED'
            events.append({'attempt': attempts, 'operation': op,
                           'elapsed_ms': elapsed, 'outcome': outcome})
            if outcome == 'DONE':
                results[op] = 'MOCK_COMPLETE'
                break
            if outcome != 'MORE':
                stop = outcome
                break
        if stop is not None:
            break
        if results[op] != 'MOCK_COMPLETE':
            stop = 'INCOMPLETE_FIXTURE'
            break
    return {'schema': 'cloudpath-collector-mock-run-v1', 'mode': 'MOCK_ONLY',
            'plan_sha256': plan_digest(p), 'attempts': attempts, 'events': events,
            'results': results, 'stop': stop, 'actual_dispatch': False,
            'security_measurements': 'NOT_PERFORMED'}
