from hashlib import sha256
import json
import socket
import threading

import pytest

from scripts import collector_approval_authority as authority
from scripts import collector_runtime_pilot as pilot
from scripts import collector_sts_fixture as sts
from test_phase8_rc81_collector_runtime import context
from test_phase8_rc82_sdk_fixture import request, setup_fake_parser, xml
from test_phase8_rc83_signed_fixture import receive_frame, send_frame
from test_phase8_rc85_sts_fixture import ROLE_ID, identity


@pytest.mark.parametrize(('case', 'stop'), [
    ('matching', None),
    ('wrong_caller', 'STS_FIXTURE_SESSION_MISMATCH'),
    ('wrong_scope', 'SIGNING_GRANT_SCOPE'),
    ('replayed_nonce', 'SIGNING_GRANT_SCOPE'),
    ('missing_identity', 'SIGNING_GRANT_SHAPE'),
    ('cancelled', 'PILOT_CANCELLED'),
])
def test_issuer_identity_must_match_before_ec2_tls(monkeypatch, case, stop):
    operation = 'describe-vpcs'
    ctx = context([operation])
    confirmed = pilot.preview(ctx)['approval_sha256']
    scope = sts.preview_sts_fixture(ctx, ROLE_ID)['scope_sha256']
    cancellation = threading.Event()
    traffic = []
    reports = []
    signed_seeds = []
    setup_fake_parser(monkeypatch)

    def sign(intent, expected, seed):
        assert intent['endpoint'] == expected['endpoint']
        assert intent['method'] == 'POST' and intent['operation'] == 'DescribeVpcs'
        signed_seeds.append(seed)
        return {'X-Amz-Security-Token': 'synthetic-token-' + seed}, b'Action=DescribeVpcs'

    monkeypatch.setattr(sts.tls.signed, '_sign_in_memory', sign)

    class Channel:
        socket = None

        def __init__(self, connection, cert, host):
            pass

        def start(self, window, deadline):
            window.wait(deadline)
            self.socket = True
            traffic.append('tls')

        def exchange(self, window, deadline, headers, body):
            window.wait(deadline)
            assert headers['X-Amz-Security-Token'].startswith('synthetic-token-')
            assert b'Action=DescribeVpcs' in body
            traffic.append('ec2')
            return 200, xml('DescribeVpcs')

        def close(self):
            traffic.append('closed')

    monkeypatch.setattr(sts.tls, '_Channel', Channel)
    monkeypatch.setattr(pilot.os, 'geteuid', lambda: 21901)
    local, remote = zip(*(socket.socketpair() for _ in range(3)), strict=True)
    worker, issuer, peer = local
    client, issuer_server, tls_peer = remote
    role_by_socket = dict(zip(local, (21902, 21903, 21904), strict=True))
    monkeypatch.setattr(sts.tls.execution, '_verified_peer',
                        lambda conn, uid: role_by_socket.get(conn) == uid)

    def run():
        reports.append(sts.serve_grant_bound_sts_fixture(
            ctx, confirmed, scope, ROLE_ID, worker, issuer, peer,
            worker_uid=21902, issuer_uid=21903, peer_uid=21904,
            fixture_certificate='local test', cancelled=cancellation))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    with client, issuer_server, tls_peer:
        client.settimeout(3)
        issuer_server.settimeout(3)
        send_frame(client, authority.canonical({
            'schema': pilot.SCHEMA, 'approval_sha256': confirmed,
            'attempt': 1, 'request': request(operation),
        }))
        challenge = json.loads(receive_frame(issuer_server))
        assert challenge['identity_scope_sha256'] == scope
        assert challenge['approval_sha256'] == confirmed
        lease = ctx['lease']
        grant = {**challenge, 'identity': identity(ctx),
                 'issued_at': lease['issued_at'], 'expires_at': lease['expires_at']}
        if case == 'wrong_caller':
            grant['identity']['result']['UserId'] = ROLE_ID + ':other'
        elif case == 'wrong_scope':
            grant['identity_scope_sha256'] = '0' * 64
        elif case == 'replayed_nonce':
            grant['nonce'] = '0' * 32
        elif case == 'missing_identity':
            del grant['identity']
        wire_grant = authority.canonical(grant)
        if case == 'cancelled':
            cancellation.set()
        else:
            send_frame(issuer_server, wire_grant)
        if stop is None:
            try:
                reply = receive_frame(client)
            except EOFError:
                reply = b''
        else:
            assert client.recv(1) == b''
    thread.join(4)
    assert not thread.is_alive()
    assert all(conn.fileno() == -1 for conn in local)
    report, = reports
    assert report['stop'] == stop
    assert not report['actual_dispatch'] and report['live_admission'] == 'DENIED'
    if stop is None:
        assert report['status'] == 'TLS_FIXTURE_COMPLETE', report
        assert reply.startswith(b'P')
        assert signed_seeds == [sha256(b'cloudpath-synthetic-test-values\0' + wire_grant).hexdigest()]
        assert traffic == ['tls', 'ec2', 'closed']
        assert report['identity_fixture'] == 'MATCHED' and report['grants'] == 1
    else:
        assert not signed_seeds
        assert traffic == ['closed']
        assert report['identity_fixture'] == 'UNVERIFIED' and report['grants'] == 0
