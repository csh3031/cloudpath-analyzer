from hashlib import sha256
import re
import socket
import ssl
import threading
import time

import pytest

from scripts import collector_approval_authority as authority
from scripts import collector_runtime_pilot as pilot
from scripts import collector_tls_fixture as tls
from scripts.collector_plan import PlanError
from test_phase8_rc81_collector_runtime import context
from test_phase8_rc82_sdk_fixture import TOKEN, request, setup_fake_parser, xml
from test_phase8_rc83_signed_fixture import receive_frame, send_frame

NONCE = b'a' * 32
OPERATIONS = ['describe-vpcs', 'describe-subnets']
REQUESTS = [request(OPERATIONS[0]), request(OPERATIONS[0], TOKEN), request(OPERATIONS[1])]
BODIES = [xml('DescribeVpcs', b'<first/>'), xml('DescribeVpcs'), xml('DescribeSubnets')]


class Wire:
    def __init__(self, wire, block=17):
        self.wire = wire
        self.block = block

    def recv(self, size):
        count = min(size, self.block)
        part, self.wire = self.wire[:count], self.wire[count:]
        return part


def raw_response(status=b'200 OK', nonce=NONCE, length=b'3', body=b'xml',
                 content_type=b'text/xml', extra=b''):
    return (b'HTTP/1.1 ' + status + b'\r\nContent-Length: ' + length + b'\r\n' +
            b'Content-Type: ' + content_type + b'\r\nX-CloudPath-Fixture-Nonce: ' +
            nonce + b'\r\n' + extra + b'\r\n' + body)


def window():
    return pilot._Window(pilot._review(context(OPERATIONS)).lease, threading.Event())


@pytest.mark.parametrize('size', [1, 17, 8192])
def test_exact_response_length_across_fragment_sizes(size):
    assert tls._response(Wire(raw_response(), size), None, window(),
                         time.monotonic() + 1, NONCE) == (200, b'xml')


@pytest.mark.parametrize('args,stop', [
    ({'nonce':b'b'*32},'TLS_FIXTURE_REPLY_MISMATCH'),
    ({'length':b'03'},'TLS_FIXTURE_LENGTH'),
    ({'length':b'-1'},'TLS_FIXTURE_LENGTH'),
    ({'length':b'99999999'},'TLS_FIXTURE_BODY_LIMIT'),
    ({'length':b'4'},'TLS_FIXTURE_RESPONSE_TRUNCATED'),
    ({'length':b'2'},'TLS_FIXTURE_BODY_LIMIT'),
    ({'content_type':b'text/plain'},'TLS_FIXTURE_CONTENT_TYPE'),
    ({'status':b'xyz'},'TLS_FIXTURE_HEADERS'),
    ({'extra':b'content-length: 3\r\n'},'TLS_FIXTURE_HEADERS'),
    ({'extra':b'Transfer-Encoding: chunked\r\n'},'TLS_FIXTURE_ENCODING'),
    ({'extra':b'Content-Encoding: gzip\r\n'},'TLS_FIXTURE_ENCODING'),
    ({'extra':b'X-Folded: value\r\n continuation\r\n'},'TLS_FIXTURE_HEADERS'),
    ({'extra':b'X-Duplicate: x\r\nX-DUPLICATE: y\r\n'},'TLS_FIXTURE_HEADERS'),
    ({'extra':b'X-Long: '+b'x'*8192+b'\r\n'},'TLS_FIXTURE_HEADER_SIZE'),
    ({'extra':b'X-NonASCII: \xff\r\n'},'TLS_FIXTURE_HEADERS'),
])
def test_invalid_or_unbound_response_is_rejected(args, stop):
    with pytest.raises(PlanError, match=stop):
        tls._response(Wire(raw_response(**args), 8192), None,
                      window(), time.monotonic() + 1, NONCE)


@pytest.mark.parametrize('cert', [None, b'bytes', '', 'invalid', '가', 'x'*8193,
                                 '-----BEGIN CERTIFICATE-----\n?\n-----END CERTIFICATE-----'])
def test_reject_missing_or_invalid_trust_anchor(cert):
    with pytest.raises(PlanError, match='TLS_FIXTURE_CERTIFICATE'):
        tls._context(cert)


def exercise(monkeypatch, case):
    ctx = context(OPERATIONS)
    confirmed = pilot.preview(ctx)['approval_sha256']
    client, worker = socket.socketpair()
    issuer, issuer_remote = socket.socketpair()
    peer, peer_remote = socket.socketpair()
    cancel = threading.Event()
    recorded = []
    result, replies = [], []
    setup_fake_parser(monkeypatch)
    monkeypatch.setattr(pilot.os, 'geteuid', lambda: 21001)
    roles = {worker:21002, issuer:21003, peer:21004}
    monkeypatch.setattr(tls.execution, '_verified_peer', lambda conn, uid: roles.get(conn) == uid)
    original_ops = BODIES.copy()

    class Controlled:
        socket = None

        def __init__(self, connection, cert, host):
            assert connection is peer and cert == 'fixture certificate'
            assert host == 'ec2.ap-northeast-2.amazonaws.com'

        def start(self, active, deadline):
            active.wait(deadline)
            recorded.append('open')
            if case == 'certificate':
                raise ssl.SSLCertVerificationError()
            self.socket = peer

        def exchange(self, active, deadline, headers, body):
            active.wait(deadline)
            assert headers == {'Content-Type':'fixture'}
            assert body in (b'DescribeVpcs', b'DescribeSubnets')
            recorded.append('exchange')
            if case == 'redirect':
                return 302, b'location'
            if case == 'denied':
                return 403, b'private'
            if case == 'cancel':
                cancel.set()
                active.wait(deadline)
            if case == 'token_reuse':
                return 200, BODIES[0]
            return 200, original_ops.pop(0)

        def close(self):
            recorded.append('close')

    def signer(*args):
        def sign(intent, active, deadline):
            active.wait(deadline)
            recorded.append('sign')
            return active, ({'Content-Type':'fixture'}, intent['operation'].encode())
        return sign

    monkeypatch.setattr(tls, '_Channel', Controlled)
    monkeypatch.setattr(tls.signed, '_signer', signer)
    if case == 'page_limit':
        monkeypatch.setattr(tls, 'MAX_FIXTURE_PAGES', 1)
    if case == 'byte_limit':
        monkeypatch.setattr(tls.sdk, 'MAX_FIXTURE_BYTES', len(BODIES[0]))
    if case == 'approval':
        provided = '0'*64
    else:
        provided = confirmed
    requests = [REQUESTS[-1]] if case == 'scope' else REQUESTS

    def run():
        result.append(tls.serve_tls_fixture(ctx, provided, worker, issuer, peer, worker_uid=21002,
                                           issuer_uid=21003, peer_uid=21003 if case=='roles' else 21004,
                                           fixture_certificate='fixture certificate', cancelled=cancel))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    with client, issuer_remote, peer_remote:
        client.settimeout(3)
        for index, body in enumerate(requests, 1):
            raw = authority.canonical({'schema':pilot.SCHEMA, 'approval_sha256':confirmed,
                                       'attempt':index, 'request':body})
            try:
                send_frame(client, raw)
                reply = receive_frame(client)
            except (BrokenPipeError, ConnectionResetError, EOFError):
                break
            assert reply[1:pilot.REPLY_HEADER] == sha256(raw).digest()
            replies.append(reply[:1])
            if reply[:1] != b'P':
                break
    thread.join(4)
    assert not thread.is_alive() and all(conn.fileno() == -1 for conn in (worker, issuer, peer))
    report, = result
    assert report['actual_dispatch'] is False and report['live_admission'] == 'DENIED'
    return report, recorded, replies


def test_signed_pages_share_one_verified_channel(monkeypatch):
    report, steps, replies = exercise(monkeypatch, 'normal')
    assert report['status'] == 'TLS_FIXTURE_COMPLETE' and report['completed_operations'] == 2
    assert report['tls_sessions'] == 1 and report['authenticated_fixture_replies'] == 3
    assert steps == ['open', *(['sign','exchange']*3), 'close']
    assert replies == [b'P']*3


@pytest.mark.parametrize('case,stop,replies,sent', [
    ('roles','TLS_FIXTURE_PEERS_UNVERIFIED',[],0),
    ('approval','TLS_FIXTURE_APPROVAL_MISMATCH',[],0),
    ('scope','MOCK_REQUEST_SCOPE',[],0),
    ('certificate','TLS_FIXTURE_CERTIFICATE_REJECTED',[],0),
    ('redirect','SDK_QUERY_FAILED',[b'E'],1),
    ('denied','SDK_QUERY_DENIED',[b'D'],1),
    ('cancel','PILOT_CANCELLED',[],1),
    ('token_reuse','SDK_REPEATED_CONTINUATION',[b'P'],2),
    ('page_limit','TLS_FIXTURE_PAGE_LIMIT',[b'P'],1),
    ('byte_limit','SDK_FIXTURE_LIMIT',[b'P'],2)
])
def test_terminal_failures_stop_transport(monkeypatch, case, stop, replies, sent):
    report, steps, actual = exercise(monkeypatch, case)
    assert report['stop'] == stop and report['status'] == 'TLS_FIXTURE_STOPPED'
    assert report['completed_operations'] == 0 and steps.count('exchange') == sent
    assert actual == replies
    if case in ('roles', 'approval', 'scope'):
        assert 'open' not in steps and 'sign' not in steps


def test_request_line_and_length_are_fixed_under_partial_tls_writes(monkeypatch):
    raw = bytearray()
    captured = []

    class ShortWrite:
        def send(self, data):
            raw.extend(data[:5])
            return min(5, len(data))

    channel = tls._Channel.__new__(tls._Channel)
    channel.socket = ShortWrite()
    channel.selector = None
    monkeypatch.setattr(tls, '_response', lambda sock, selector, active, deadline, nonce: captured.append(nonce))
    channel.exchange(window(), time.monotonic()+1, {'Host':'ec2.ap-northeast-2.amazonaws.com'}, b'Action=DescribeVpcs')
    head, body = bytes(raw).split(b'\r\n\r\n', 1)
    assert head.startswith(b'POST / HTTP/1.1\r\nHost: ec2.ap-northeast-2.amazonaws.com')
    assert b'Content-Length: 19' in head and body == b'Action=DescribeVpcs'
    assert len(captured) == 1 and re.fullmatch(rb'[0-9a-f]{32}',captured[0])
    assert head.endswith(b'X-CloudPath-Fixture-Nonce: '+captured[0])
