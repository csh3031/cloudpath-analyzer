from hashlib import sha256
import json
import socket
import threading
import time

import pytest

from scripts import collector_approval_authority as authority
from scripts import collector_runtime_pilot as pilot
from scripts import collector_signed_fixture as signed
from scripts.collector_plan import PlanError
from test_phase8_rc81_collector_runtime import context, read_exact
from test_phase8_rc82_sdk_fixture import TOKEN, request, setup_fake_parser, xml

LEASE_ID = 'synthetic-run'
PRIVATE = 'fixture-private-rejected-value'
OPERATIONS_USED = ['describe-vpcs', 'describe-subnets']
FRAMES = [request('describe-vpcs'), request('describe-vpcs', TOKEN), request('describe-subnets')]


def send_frame(conn, data):
    conn.sendall(pilot.FRAME_LENGTH.pack(len(data)) + data)


def receive_frame(conn):
    length, = pilot.FRAME_LENGTH.unpack(read_exact(conn, 4))
    return read_exact(conn, length)


def run_fixture(monkeypatch, *, change_grant=None, change_context=None, change_wire=None,
                frames=FRAMES, confirmed=None, worker_uid=20002, issuer_uid=20003,
                bad_peer=None, use_kernel=False, cancel_at=None, short_grant=False):
    ctx = context(OPERATIONS_USED)
    planned = pilot.preview(ctx)['approval_sha256']
    worker, peer = socket.socketpair()
    issuer, issuer_peer = socket.socketpair()
    cancel = threading.Event()
    signed_calls, challenges, pages, results, errors = [], [], [], [], []
    seen = setup_fake_parser(monkeypatch)
    codec = signed.sdk.SdkModelCodec()
    original = codec.request

    def wire(*args):
        intent = original(*args)
        if change_wire:
            change_wire(intent)
        return intent

    codec.request = wire
    original_sign = signed._sign_in_memory

    def sign(intent, expected, seed):
        if change_wire:
            original_sign(intent, expected, seed)
        assert intent['endpoint'] == expected['endpoint'] and intent['method'] == 'POST'
        signed_calls.append((intent.copy(), seed))
        if cancel_at == 'sign':
            cancel.set()

    monkeypatch.setattr(signed, '_sign_in_memory', sign)
    if not use_kernel:
        monkeypatch.setattr(signed.pilot.os, 'geteuid', lambda: 20001)
        monkeypatch.setattr(signed.execution, '_verified_peer', lambda conn, uid:
                            ((conn, uid) in ((peer, 20002), (issuer, 20003))) and conn is not bad_sockets.get(bad_peer))
    bad_sockets = {'worker': peer, 'issuer': issuer}
    fixtures = {'describe-vpcs': [(200, xml('DescribeVpcs', b'<first/>')), (200, xml('DescribeVpcs'))],
                'describe-subnets': [(200, xml('DescribeSubnets'))]}
    if change_context:
        change_context(ctx)
    if cancel_at == 'before':
        cancel.set()

    def respond():
        with issuer_peer:
            issuer_peer.settimeout(3)
            try:
                challenge = json.loads(receive_frame(issuer_peer))
            except (EOFError, ConnectionResetError):
                return
            except Exception as exc:
                errors.append(exc)
                return
            challenges.append(challenge)
            grant = challenge | {'issued_at': ctx['lease']['issued_at'], 'expires_at': ctx['lease']['expires_at']}
            if short_grant:
                grant['expires_at'] -= 30
            try:
                if cancel_at == 'attest':
                    cancel.set()
                    return
                blob = change_grant(grant) if change_grant else authority.canonical(grant)
                send_frame(issuer_peer, blob)
                assert issuer_peer.recv(1) == b''
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as exc:
                errors.append(exc)

    def server():
        results.append(signed.serve_signed_fixture(
            ctx, planned if confirmed is None else confirmed, fixtures, peer, issuer,
            worker_uid=worker_uid, issuer_uid=issuer_uid, cancelled=cancel))

    issuer_thread = threading.Thread(target=respond, daemon=True)
    running = threading.Thread(target=server, daemon=True)
    issuer_thread.start()
    running.start()
    with worker:
        worker.settimeout(3)
        for index, body in enumerate(frames, 1):
            raw = authority.canonical({'schema': pilot.SCHEMA, 'approval_sha256': planned,
                                       'attempt': index, 'request': body})
            try:
                send_frame(worker, raw)
                response = receive_frame(worker)
            except (EOFError, ConnectionResetError, BrokenPipeError):
                break
            assert response[1:pilot.REPLY_HEADER] == sha256(raw).digest()
            pages.append(response[pilot.REPLY_HEADER:])
    running.join(4)
    issuer_thread.join(4)
    assert not running.is_alive() and not issuer_thread.is_alive() and not errors, errors
    assert peer.fileno() == issuer.fileno() == -1
    result, = results
    assert result['actual_dispatch'] is False and result['live_admission'] == 'DENIED'
    assert PRIVATE not in str(result)
    return result, challenges, signed_calls, pages, seen


def test_one_grant_for_ordered_pages_and_new_nonce(monkeypatch):
    with monkeypatch.context() as patch:
        first, queries, signatures, pages, _ = run_fixture(patch, short_grant=True)
    with monkeypatch.context() as patch:
        second, again, second_signatures, _, _ = run_fixture(patch)
    assert first == second == {
        'status': 'SIGNED_FIXTURE_COMPLETE', 'stop': None, 'requests': 3,
        'completed_operations': 2, 'signed_requests': 3, 'grants': 1,
        'actual_dispatch': False, 'live_admission': 'DENIED'}
    assert len(queries) == len(again) == 1
    assert queries[0]['lease_id'] == LEASE_ID
    assert queries[0]['nonce'] != again[0]['nonce']
    assert len({seed for _, seed in signatures}) == 1 and signatures[0][1] != second_signatures[0][1]
    assert [intent['operation'] for intent, _ in signatures] == ['DescribeVpcs', 'DescribeVpcs', 'DescribeSubnets']
    assert signatures[1][0]['form']['NextToken'] == TOKEN
    assert len(pages) == 3 and all(seed.encode() not in page for _, seed in signatures for page in pages)


@pytest.mark.parametrize('case, expected', [
    ('wrong_worker', 'SIGNING_PEERS_UNVERIFIED'), ('wrong_issuer', 'SIGNING_PEERS_UNVERIFIED'),
    ('same_uid', 'SIGNING_PEERS_UNVERIFIED'), ('root_uid', 'SIGNING_PEERS_UNVERIFIED'),
    ('kernel_peer', 'SIGNING_PEERS_UNVERIFIED'), ('bad_confirmation', 'SIGNING_APPROVAL_MISMATCH'),
    ('scope_change', 'PILOT_SCOPE_CHANGED'), ('pre_cancelled', 'PILOT_CANCELLED'),
    ('wrong_operation', 'MOCK_REQUEST_SCOPE'), ('wrong_vpc', 'MOCK_REQUEST_FILTER'),
    ('no_request', 'PILOT_FRAME_INCOMPLETE')])
def test_issuer_uncontacted_until_admitted_request(monkeypatch, case, expected):
    scenarios = {
        'wrong_worker': {'bad_peer': 'worker'}, 'wrong_issuer': {'bad_peer': 'issuer'},
        'same_uid': {'issuer_uid': 20002}, 'root_uid': {'issuer_uid': 0},
        'kernel_peer': {'use_kernel': True}, 'bad_confirmation': {'confirmed': '0' * 64},
        'scope_change': {'change_context': lambda ctx: ctx.update(scope_sha256=PRIVATE)},
        'pre_cancelled': {'cancel_at': 'before'}, 'wrong_operation': {'frames': [FRAMES[2]]},
        'wrong_vpc': {'frames': [FRAMES[0] | {'filters': [{'name': 'vpc-id', 'values': ['vpc-87654321']}]}]},
        'no_request': {'frames': []},
    }
    report, issuer, signing, pages, _ = run_fixture(monkeypatch, **scenarios[case])
    assert report['stop'] == expected
    assert not issuer and not signing and not pages
    assert report['grants'] == report['signed_requests'] == report['requests'] == 0


def grant_variant(grant, case):
    if case == 'oversize':
        return b'a' * (signed.GRANT_LIMIT + 1)
    if case == 'trailing':
        return authority.canonical(grant) + b'\n'
    if case == 'duplicate':
        return authority.canonical(grant)[:-1] + b',"nonce":"replay"}'
    if case == 'nonascii':
        return b'\xff'
    if case == 'expires_at':
        grant['expires_at'] += 1
    elif case == 'issued_at':
        grant['issued_at'] = grant['expires_at'] - 1
    else:
        grant[case] = PRIVATE
    return authority.canonical(grant)


@pytest.mark.parametrize('case, expected', [
    ('nonce', 'SIGNING_GRANT_SCOPE'), ('lease_id', 'SIGNING_GRANT_SCOPE'),
    ('approval_sha256', 'SIGNING_GRANT_SCOPE'), ('schema', 'SIGNING_GRANT_SCOPE'),
    ('credentials', 'SIGNING_GRANT_SHAPE'), ('expires_at', 'SIGNING_GRANT_WINDOW'),
    ('issued_at', 'PILOT_LEASE_EXPIRED'), ('trailing', 'SIGNING_GRANT_ENCODING'),
    ('duplicate', 'SIGNING_GRANT_ENCODING'), ('nonascii', 'SIGNING_GRANT_ENCODING'),
    ('oversize', 'PILOT_FRAME_LIMIT')])
def test_malformed_or_reused_grant_stops_before_signing(monkeypatch, case, expected):
    report, issuer, signing, pages, _ = run_fixture(monkeypatch, change_grant=lambda grant: grant_variant(grant, case))
    assert report['stop'] == expected and len(issuer) == 1
    assert not signing and not pages
    assert report['grants'] == report['signed_requests'] == report['requests'] == 0


@pytest.mark.parametrize('at', ['attest', 'sign'])
def test_cancellation_during_grant_or_signature_delivers_no_page(monkeypatch, at):
    report, issuer, signing, pages, _ = run_fixture(monkeypatch, cancel_at=at)
    assert report['stop'] == 'PILOT_CANCELLED'
    assert len(issuer) == 1 and len(signing) == (at == 'sign')
    assert not pages and report['requests'] == report['signed_requests'] == 0


def test_no_signed_continuation_against_previous_response(monkeypatch):
    report, issuer, signing, pages, seen = run_fixture(monkeypatch, frames=[
        FRAMES[0], request('describe-vpcs', 'reused-token'), FRAMES[2]])
    assert report['stop'] == 'MOCK_REQUEST_CONTINUATION'
    assert len(issuer) == len(signing) == len(pages) == len(seen) == 1


@pytest.mark.parametrize('change', [
    {'endpoint': 'http://ec2.ap-northeast-2.amazonaws.com'},
    {'endpoint': 'https://ec2.us-east-1.amazonaws.com'},
    {'endpoint': 'https://ec2.ap-northeast-2.amazonaws.com?anything=1'},
    {'endpoint': 'https://ec2.ap-northeast-2.amazonaws.com:443'},
    {'endpoint': 'https://ec2.ap-northeast-2.amazonaws.com/redirect'},
    {'method': 'GET'},
    {'verify_tls': False},
])
def test_no_request_handoff_for_modified_destination_or_method(monkeypatch, change):
    report, issuer, signing, pages, _ = run_fixture(monkeypatch, change_wire=lambda intent: intent.update(change))
    assert report['stop'] == 'SIGNING_WIRE_SCOPE'
    assert len(issuer) == 1 and not signing and not pages


def test_expiry_in_restricted_window_prevents_next_page(monkeypatch):
    reviewed = pilot._review(context(OPERATIONS_USED))
    parent = pilot._Window(reviewed.lease, threading.Event())
    local, remote = socket.socketpair()

    def issue():
        with remote:
            challenge = json.loads(receive_frame(remote))
            send_frame(remote, authority.canonical(challenge | {
                'issued_at': reviewed.lease['issued_at'], 'expires_at': reviewed.lease['expires_at'] - 10}))

    running = threading.Thread(target=issue, daemon=True)
    running.start()
    with local:
        restricted, _ = signed._attest(reviewed, local, parent, time.monotonic() + 2)
    running.join(3)
    assert not running.is_alive() and restricted.deadline < parent.deadline
    monkeypatch.setattr(pilot.time, 'time', lambda: restricted.expires)
    parent.check()
    with pytest.raises(PlanError, match='PILOT_LEASE_EXPIRED'):
        restricted.check()
