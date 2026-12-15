"""Offline worker transaction over an already-connected local authority socket.

Trusted launcher/peer identity are prerequisites, not established by this module.
No socket creation, AWS SDK, credentials, real requests, export or automatic retry.
A consumed approval stays consumed even if validation or delivery fails.
"""
import os
import socket
import struct
import time
from scripts import collector_adapter_contract as adapter
from scripts import collector_approval_authority as authority

MAX_REPLY = 256
TIME_LIMIT = 2.0


def _verified_peer(conn, expected_uid):
    """Check the kernel identity of a connected local stream peer."""
    if (type(conn) is not socket.socket or conn.family != socket.AF_UNIX
            or conn.type & socket.SOCK_STREAM != socket.SOCK_STREAM):
        return False
    try:
        _, uid, _ = struct.unpack('=iII', conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('=iII')))
        return uid == expected_uid
    except (OSError, ValueError, AttributeError, struct.error):
        return False


def _authority_reply(conn, expected_uid, request, expected):
    """Single bounded, peer-checked exchange with an exact expected reply."""
    if not _verified_peer(conn, expected_uid):
        return 'PEER_UNVERIFIED'
    # From here a failure could mean the request was committed but reply lost.
    try:
        deadline = time.monotonic() + TIME_LIMIT
        conn.settimeout(TIME_LIMIT)
        conn.sendall(request)
        conn.shutdown(socket.SHUT_WR)
        raw = bytearray()
        while len(raw) <= MAX_REPLY:
            left = deadline - time.monotonic()
            if left <= 0:
                return 'UNCERTAIN'
            conn.settimeout(left)
            part = conn.recv(MAX_REPLY + 1 - len(raw))
            if not part:
                for state in (expected, 'DENIED'):
                    if raw == authority.canonical({'status': state, 'live_admission': 'DENIED'}):
                        return state
                return 'UNCERTAIN'
            raw.extend(part)
        return 'UNCERTAIN'
    except (OSError, ValueError):
        return 'UNCERTAIN'


def _consume(conn, expected_uid, request):
    return _authority_reply(conn, expected_uid, request, 'CONSUMED')

def _out(status, consumption='NOT_ATTEMPTED', result=None):
    return dict(schema='cloudpath-offline-execution-v1', status=status,
                authority_reply=consumption, result=result, retry_permitted=False,
                actual_dispatch=False, private_data_returned=False,
                live_admission='DENIED', release_approval='PENDING',
                production_deployment='NOT_PERFORMED',
                process_tree='NOT_VERIFIED')


def execute(scope, confirmed_scope, fixture, conn, *, authority_uid):
    """Validate prospective scope, consume once, then review synthetic results.

    The socket and expected UID must be supplied by a trusted launcher. This
    function neither provisions roles nor proves the caller is an operator.
    Inputs must remain exclusively owned by the worker during the call.
    Returns only bounded status/digests; no private data or credentials.
    """
    try:
        if (type(authority_uid) is not int or not 0 < authority_uid < 2**32-1
                or os.geteuid() == 0 or authority_uid == os.geteuid()):
            return _out('OFFLINE_PEER_UNVERIFIED')
        try:
            request = adapter.approval_request('CONSUME', scope, confirmed_scope)
        except Exception:
            return _out('OFFLINE_SCOPE_REJECTED')
        state = _consume(conn, authority_uid, request)
        if state != 'CONSUMED':
            return _out('OFFLINE_CONSUMPTION_NOT_CONFIRMED', state)
        try:
            result = adapter.review_result(scope, confirmed_scope, fixture)
        except Exception:
            return _out('OFFLINE_CONSUMED_RESULT_REJECTED', state)
        return _out('OFFLINE_CONSUMED_RESULT_REVIEWED', state, result)
    finally:
        if type(conn) is socket.socket:
            conn.close()
