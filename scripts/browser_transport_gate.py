"""Offline acceptance gate for transport-v3 synthetic loopback QA metadata.

Not a runtime server feature or a proof of OS network isolation. The caller
must independently verify package/source hashes and functional case results.
"""
from collections import Counter
import math

FAILURES = frozenset(('browser_request_failed', 'server_exception',
                      'server_accept_failed', 'route_continue_error'))
CHAIN = ('browser_request', 'route_continue_start', 'route_continue_ok',
         'server_accepted', 'server_handler_setup', 'server_received',
         'server_status', 'server_handler_finish', 'browser_response')
EVENTS = frozenset(CHAIN) | FAILURES | {'browser_request_finished'}
HTTP_EVENTS = frozenset(('browser_request', 'route_continue_start', 'route_continue_ok',
                         'server_received', 'server_status', 'browser_response',
                         'browser_request_finished'))
PATHS = frozenset(('/', '/iac-services', '/api/context', '/api/iac-services', '/favicon.ico', 'OTHER'))


def validate_transport(trace):
    """Fail closed on missing, contradictory or failed transport evidence.

    Applies to the current one-request-per-connection HTTP/1.0 QA harness;
    changes to connection reuse or unrelated concurrent clients need a new
    versioned contract. HTTP 400 responses are not transport errors. Browser
    requestfinished is not a completeness requirement (observed missing on 400).
    Returns counts only; never emits request data or raw exception contents.
    """
    def require(ok, code):
        if not ok:
            raise ValueError(code)
    require(type(trace) is dict, 'TRANSPORT_MISSING')
    rows = trace.get('retained_events')
    require(type(rows) is list and 0 < len(rows) <= 16000, 'TRANSPORT_EVENT_LIMIT')
    require(trace.get('max_retained') == 16000 and trace.get('total_events') == len(rows)
            and trace.get('dropped_events') == 0 and trace.get('dropped_failure_events') == 0,
            'TRANSPORT_INCOMPLETE')
    require(trace.get('failure_events') == [], 'TRANSPORT_FAILURE')
    counts = Counter()
    per_event = {e: Counter() for e in HTTP_EVENTS}
    statuses = {e: Counter() for e in ('server_status', 'browser_response')}
    last_ms = -1
    for i, row in enumerate(rows, 1):
        require(type(row) is dict and set(row) <= {'seq','ms','event','path','method','status','checkpoint','failure','errno','winerror'}, 'TRANSPORT_ROW_SHAPE')
        require(type(row.get('seq')) is int and row['seq'] == i, 'TRANSPORT_SEQUENCE')
        ms = row.get('ms')
        require(type(ms) in (int,float) and math.isfinite(ms) and ms >= 0 and ms >= last_ms, 'TRANSPORT_TIME')
        last_ms = ms
        event = row.get('event'); path = row.get('path')
        require(type(event) is str and event in EVENTS and type(path) is str and path in PATHS, 'TRANSPORT_EVENT_TYPE')
        require(event not in FAILURES, 'TRANSPORT_FAILURE')
        require(not ({'failure','errno','winerror'} & set(row)), 'TRANSPORT_ERROR_METADATA')
        checkpoint = row.get('checkpoint')
        require(type(checkpoint) is str and len(checkpoint) <= 120, 'TRANSPORT_CHECKPOINT')
        counts[event] += 1
        if event in HTTP_EVENTS:
            method = row.get('method')
            require(type(method) is str and method in ('GET','POST'), 'TRANSPORT_METHOD')
            per_event[event][path, method] += 1
            if event in statuses:
                status = row.get('status')
                require(type(status) is int and 100 <= status <= 599, 'TRANSPORT_STATUS')
                statuses[event][path, method, status] += 1
    require(trace.get('event_counts') == dict(counts), 'TRANSPORT_COUNTER_MISMATCH')
    n = counts['browser_request']
    require(n > 0 and all(counts[e] == n for e in CHAIN), 'TRANSPORT_CHAIN_MISMATCH')
    requests = per_event['browser_request']
    require(all(per_event[e] == requests for e in HTTP_EVENTS - {'browser_request_finished'}), 'TRANSPORT_PATH_MISMATCH')
    require(statuses['server_status'] == statuses['browser_response'], 'TRANSPORT_RESPONSE_MISMATCH')
    require(not (per_event['browser_request_finished'] - requests), 'TRANSPORT_FINISH_MISMATCH')
    return {'status':'PASS', 'contract':'transport-v3-complete-v1', 'requests':n,
            'events':len(rows), 'failure_events':0, 'dropped_events':0,
            'request_finished':counts['browser_request_finished']}
