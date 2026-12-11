"""Independent, one-shot Collector boundary for a trusted local synthetic peer.

The launcher owns both connected Unix streams and supplies their distinct Linux
UIDs. This pilot uses synthetic leases and an offline analysis child. It has no
SDK, credentials, AWS transport, caller commands, or observed-inventory export.
"""
import os
import selectors
import socket
import struct
import threading
import time
from dataclasses import dataclass
from hashlib import sha256

from backend.aws import snapshot
from scripts import collector_adapter_contract as adapter
from scripts import collector_analyzer_integration as analyzer
from scripts import collector_approval_authority as authority
from scripts import collector_offline_execution as execution
from scripts import collector_session_contract as session
from scripts.collector_mock_pipeline import MAX_FIXTURE_BYTES, MAX_RUN_NODES, _identities
from scripts.collector_mock_projection import MAX_BYTES, _parse, project_mock_page
from scripts.collector_plan import PlanError, _require, _shape, check_mock_candidate, validate_plan
from scripts.collector_request_contract import _check_request

SCHEMA = 'cloudpath-collector-runtime-pilot-v1'
CONTEXT_FIELDS = frozenset(('scope', 'scope_sha256', 'caller', 'lease', 'session_sha256'))
FRAME_LENGTH = struct.Struct('!I')
REPLY_HEADER = 1 + 32
PAGE_DEADLINE_SECONDS = 10
POLL_SECONDS = 0.05


@dataclass(frozen=True)
class _Reviewed:
    plan: dict
    receipt: dict
    lease: dict
    identity: dict
    digest: str


def _review(context):
    _shape(context, CONTEXT_FIELDS, 'PILOT_CONTEXT')
    scope = context['scope']
    reviewed = adapter.review_scope(scope)
    scope_digest = reviewed['scope_sha256']
    _require(type(context['scope_sha256']) is str and context['scope_sha256'] == scope_digest, 'PILOT_SCOPE_CHANGED')
    p = validate_plan(scope['plan'])
    receipt = dict(scope['receipt'])
    lease = session._lease(p, receipt, context['lease'])
    lease_digest = session.contract_digest(p, receipt, scope['role'], scope['policy'], context['caller'], lease)
    _require(type(context['session_sha256']) is str and context['session_sha256'] == lease_digest,
             'PILOT_SESSION_CHANGED')
    material = authority.canonical({'schema':SCHEMA, 'scope_sha256':scope_digest,
                                    'session_sha256':lease_digest, 'purpose':'SYNTHETIC_LOCAL_PAGES_ONLY'})
    return _Reviewed(p, receipt, lease, {k:p[k] for k in ('mode','account','partition','region')},
                     sha256(material).hexdigest())


def preview(context):
    """Return the prospective synthetic approval identifier and its bounds."""
    review = _review(context)
    return {'schema':SCHEMA, 'status':'PILOT_SCOPE_REVIEWED', 'approval_sha256':review.digest,
            'operation_count':len(review.plan['operations']), 'attempt_limit':review.plan['max_attempts'],
            'live_admission':'DENIED'}


def approval_request(action, context, confirmed):
    """Build a local broker request. Successful preview does not grant a lease."""
    reviewed = _review(context)
    _require(type(confirmed) is str and confirmed == reviewed.digest, 'PILOT_CONFIRMATION_CHANGED')
    _require(type(action) is str and action in authority.ACTIONS, 'PILOT_ACTION')
    return authority.request_bytes(action, confirmed)


class _Window:
    def __init__(self, lease, cancelled):
        _require(type(cancelled) is threading.Event, 'PILOT_CANCEL_SIGNAL')
        self.cancelled = cancelled
        self.issued = lease['issued_at']
        self.expires = lease['expires_at']
        self.deadline = time.monotonic() + (self.expires - time.time())
        self.check()

    def check(self):
        _require(not self.cancelled.is_set(), 'PILOT_CANCELLED')
        now = time.monotonic()
        _require(self.issued <= time.time() < self.expires and now < self.deadline, 'PILOT_LEASE_EXPIRED')
        return now

    def wait(self, page_deadline):
        remaining = page_deadline - self.check()
        _require(remaining > 0, 'PILOT_PAGE_TIMEOUT')
        return min(remaining, POLL_SECONDS)


def _ready(selector, window, deadline):
    while not selector.select(window.wait(deadline)):
        pass
    window.wait(deadline)


def _send_frame(conn, selector, payload, window, deadline):
    pending = memoryview(FRAME_LENGTH.pack(len(payload)) + payload)
    selector.modify(conn, selectors.EVENT_WRITE)
    while pending:
        _ready(selector, window, deadline)
        try:
            written = conn.send(pending)
        except BlockingIOError:
            continue
        _require(written > 0, 'PILOT_FRAME_INCOMPLETE')
        pending = pending[written:]


def _read_frame(conn, selector, window, deadline, *, minimum, maximum):
    selector.modify(conn, selectors.EVENT_READ)

    def read(length):
        data = bytearray()
        while len(data) < length:
            _ready(selector, window, deadline)
            try:
                part = conn.recv(min(length - len(data), 16384))
            except BlockingIOError:
                continue
            _require(bool(part), 'PILOT_FRAME_INCOMPLETE')
            data.extend(part)
        return bytes(data)

    size, = FRAME_LENGTH.unpack(read(FRAME_LENGTH.size))
    _require(minimum <= size <= maximum, 'PILOT_FRAME_LIMIT')
    return read(size)


def _exchange(conn, request, window):
    encoded = authority.canonical(request)
    binding = sha256(encoded).digest()
    deadline = window.check() + PAGE_DEADLINE_SECONDS
    conn.setblocking(False)
    with selectors.DefaultSelector() as selector:
        selector.register(conn, selectors.EVENT_WRITE)
        _send_frame(conn, selector, encoded, window, deadline)
        payload = _read_frame(conn, selector, window, deadline, minimum=REPLY_HEADER,
                              maximum=REPLY_HEADER + MAX_BYTES)

    _require(payload[1:REPLY_HEADER] == binding, 'PILOT_REPLY_MISMATCH')
    if payload == b'D' + binding:
        raise PlanError('PILOT_QUERY_DENIED')
    _require(payload[:1] == b'P' and len(payload) > REPLY_HEADER, 'PILOT_QUERY_FAILED')
    window.wait(deadline)
    return payload[REPLY_HEADER:]


def _valid_roles(authority_uid, adapter_uid):
    actors = (os.geteuid(), authority_uid, adapter_uid)
    return all(type(uid) is int and 0 < uid < 2**32-1 for uid in actors) and len(set(actors)) == 3


def _collect(review, conn, window, audit):
    plan = review.plan
    bytes_used = nodes = attempts = 0
    started = window.check()
    inventory = {}
    for operation in plan['operations']:
        group, filter_name = snapshot.OPERATIONS[operation]
        rows, ids, tokens = [], set(), set()
        continuation = None
        while True:
            window.check()
            check_mock_candidate(plan, review.receipt, review.identity, int(time.time()),
                                 cancelled=window.cancelled.is_set(), attempts_used=attempts,
                                 operation=operation)
            body = dict(mode='MOCK_ONLY', operation=operation, account=plan['account'],
                        region=plan['region'], filters=[{'name':filter_name,'values':[plan['vpc_id']]}])
            if continuation is not None:
                body['continuation'] = continuation
            _check_request(plan, operation, body, continuation)
            attempts += 1
            event = {'attempt':attempts, 'operation':operation, 'status':'INCOMPLETE',
                     'started_ms':int((window.check() - started) * 1000)}
            audit.append(event)
            raw = _exchange(conn, {'schema':SCHEMA, 'approval_sha256':review.digest,
                                   'attempt':attempts, 'request':body}, window)
            bytes_used += len(raw)
            _require(bytes_used <= MAX_FIXTURE_BYTES, 'PILOT_RUN_BYTE_LIMIT')
            projected = project_mock_page(plan, operation, raw)
            counts = projected['mock_audit']
            nodes += counts['projected_nodes']
            _require(nodes <= MAX_RUN_NODES, 'PILOT_RUN_NODE_LIMIT')
            page_rows = projected['private_projection'][group]
            page_ids = _identities(group, page_rows)
            _require(len(page_ids) == len(set(page_ids)) and not ids.intersection(page_ids),
                     'PILOT_DUPLICATE_RESOURCE')
            ids.update(page_ids)
            rows.extend(page_rows)
            _require(group != 'Vpcs' or len(rows) <= 1, 'PILOT_VPC_SCOPE')
            if counts['continuation_present']:
                continuation = _parse(raw)['NextToken']
                _require(continuation not in tokens, 'PILOT_REPEATED_CONTINUATION')
                tokens.add(continuation)
                event.update(status='MORE', rows=counts['rows'], discarded_fields=counts['discarded_fields'],
                             completed_ms=int((window.check() - started) * 1000))
            else:
                event.update(status='COMPLETE', rows=counts['rows'], discarded_fields=counts['discarded_fields'],
                             completed_ms=int((window.check() - started) * 1000))
                inventory[group] = rows
                break
    return inventory


def execute(context, confirmed, authority_conn, adapter_conn, *, authority_uid, adapter_uid, cancelled):
    """Consume a synthetic grant and read through two kernel-checked local peers.

    Both sockets transfer ownership to this call. An uncertain approval reply or
    partial result is terminal. Only fixed status, counts and an optional
    synthetic aggregate are returned. The trusted launcher owns containment.
    """
    events = []
    result = {'schema':SCHEMA, 'status':'PILOT_STOPPED', 'authority_reply':'NOT_ATTEMPTED',
              'stop':None, 'events':events, 'summary':None, 'actual_dispatch':False,
              'live_admission':'DENIED', 'retry_permitted':False, 'release_approval':'PENDING'}
    try:
        _require(_valid_roles(authority_uid, adapter_uid), 'PILOT_UID_ROLES')
        _require(execution._verified_peer(authority_conn, authority_uid)
                 and execution._verified_peer(adapter_conn, adapter_uid), 'PILOT_PEER_UNVERIFIED')
        review = _review(context)
        _require(type(confirmed) is str and confirmed == review.digest, 'PILOT_CONFIRMATION_CHANGED')
        window = _Window(review.lease, cancelled)
        started_at = int(time.time())
        grant = execution._consume(authority_conn, authority_uid, authority.request_bytes('CONSUME', review.digest))
        result['authority_reply'] = grant
        _require(grant == 'CONSUMED', 'PILOT_GRANT_UNCONFIRMED')
        window.check()
        inventory = _collect(review, adapter_conn, window, events)
        summary = None
        if set(inventory) == set(snapshot.SCHEMAS):
            window.check()
            raw = analyzer._summary_input(review.plan, started_at, inventory)
            summary = analyzer._run_child(raw, analyzer._summary(raw), cancelled)
        window.check()
        result.update(status='PILOT_COMPLETE', summary=summary)
    except PlanError as exc:
        result['stop'] = str(exc)
    except Exception:
        result['stop'] = 'PILOT_EXECUTION_FAILED'
    finally:
        for conn in (authority_conn, adapter_conn):
            if type(conn) is socket.socket:
                conn.close()
    return result
