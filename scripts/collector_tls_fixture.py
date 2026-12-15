"""Send synthetic signed requests to one kernel-checked local TLS fixture.

The socket is already connected, Unix-only and bound to a trusted launcher role.
The certificate is for this fixture. This module creates no outbound connection.
"""
from hashlib import sha256
import os
import re
import secrets
import selectors
import socket
import ssl

from scripts import collector_offline_execution as execution
from scripts import collector_runtime_pilot as pilot
from scripts import collector_sdk_fixture as sdk
from scripts import collector_signed_fixture as signed
from scripts import collector_transport_contract as transport
from scripts.collector_mock_pipeline import MAX_FIXTURE_PAGES
from scripts.collector_plan import PlanError, _require

HEADER_LIMIT = 8192
FIXTURE_NONCE = b'x-cloudpath-fixture-nonce'
_HEADER = re.compile(rb'[A-Za-z0-9-]+')
_STATUS = re.compile(rb'HTTP/1\.1 ([1-5][0-9]{2}) [ -~]*')
_LENGTH = re.compile(rb'0|[1-9][0-9]{0,7}')
_XML_TYPE = re.compile(rb'(?:application|text)/xml(?:; charset=utf-8)?', re.I)


def _context(cert):
    _require(type(cert) is str and cert.isascii() and 0 < len(cert) <= 8192
             and cert.count('-----BEGIN CERTIFICATE-----') == cert.count('-----END CERTIFICATE-----') == 1,
             'TLS_FIXTURE_CERTIFICATE')
    try:
        fingerprint = sha256(ssl.PEM_cert_to_DER_cert(cert)).digest()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.hostname_checks_common_name = False
        context.load_verify_locations(cadata=cert)
    except (ssl.SSLError, ValueError):
        raise PlanError('TLS_FIXTURE_CERTIFICATE') from None
    return context, fingerprint


def _io(sock, selector, window, deadline, operation, *args):
    while True:
        window.wait(deadline)
        try:
            return operation(*args)
        except ssl.SSLWantReadError:
            selector.modify(sock, selectors.EVENT_READ)
        except ssl.SSLWantWriteError:
            selector.modify(sock, selectors.EVENT_WRITE)
        pilot._ready(selector, window, deadline)


def _response(sock, selector, window, deadline, nonce):
    raw = bytearray()
    while b'\r\n\r\n' not in raw:
        _require(len(raw) < HEADER_LIMIT, 'TLS_FIXTURE_HEADER_SIZE')
        part = _io(sock, selector, window, deadline, sock.recv, HEADER_LIMIT - len(raw))
        _require(bool(part), 'TLS_FIXTURE_RESPONSE_TRUNCATED')
        raw.extend(part)
    head, body = raw.split(b'\r\n\r\n', 1)
    status, *lines = bytes(head).split(b'\r\n')
    match = _STATUS.fullmatch(status)
    _require(match is not None and len(lines) <= 16, 'TLS_FIXTURE_HEADERS')
    code = int(match[1])
    headers = {}
    for line in lines:
        name, colon, value = line.partition(b':')
        name = name.lower()
        _require(colon and _HEADER.fullmatch(name) and name not in headers
                 and all(32 <= byte <= 126 for byte in value), 'TLS_FIXTURE_HEADERS')
        headers[name] = value.strip()
    _require(headers.get(FIXTURE_NONCE) == nonce, 'TLS_FIXTURE_REPLY_MISMATCH')
    _require(b'transfer-encoding' not in headers and headers.get(b'content-encoding', b'identity') == b'identity',
             'TLS_FIXTURE_ENCODING')
    length = headers.get(b'content-length', b'')
    _require(_LENGTH.fullmatch(length), 'TLS_FIXTURE_LENGTH')
    size = int(length)
    _require(size <= sdk.MAX_BYTES and len(body) <= size, 'TLS_FIXTURE_BODY_LIMIT')
    _require(code != 200 or _XML_TYPE.fullmatch(headers.get(b'content-type', b'')),
             'TLS_FIXTURE_CONTENT_TYPE')
    while len(body) < size:
        part = _io(sock, selector, window, deadline, sock.recv, min(16384, size - len(body)))
        _require(bool(part), 'TLS_FIXTURE_RESPONSE_TRUNCATED')
        body.extend(part)
    window.wait(deadline)
    return code, bytes(body)


class _Channel:
    def __init__(self, connection, cert, host):
        self.connection = connection
        self.context, self.fingerprint = _context(cert)
        self.host = host
        self.socket = None
        self.selector = selectors.DefaultSelector()

    def start(self, window, deadline):
        self.connection.setblocking(False)
        self.socket = self.context.wrap_socket(self.connection, server_hostname=self.host,
                                               do_handshake_on_connect=False, suppress_ragged_eofs=False)
        self.selector.register(self.socket, selectors.EVENT_READ)
        _io(self.socket, self.selector, window, deadline, self.socket.do_handshake)
        _require(sha256(self.socket.getpeercert(binary_form=True)).digest() == self.fingerprint,
                 'TLS_FIXTURE_CERTIFICATE_PIN')
        window.wait(deadline)

    def exchange(self, window, deadline, headers, body):
        nonce = secrets.token_hex(16).encode('ascii')
        head = ['POST / HTTP/1.1', *(f'{name}: {value}' for name, value in headers.items()),
                f'Content-Length: {len(body)}', 'Accept-Encoding: identity',
                'X-CloudPath-Fixture-Nonce: ' + nonce.decode('ascii')]
        payload = memoryview(('\r\n'.join(head) + '\r\n\r\n').encode('ascii') + body)
        while payload:
            count = _io(self.socket, self.selector, window, deadline, self.socket.send, payload)
            _require(count > 0, 'TLS_FIXTURE_SEND_INCOMPLETE')
            payload = payload[count:]
        return _response(self.socket, self.selector, window, deadline, nonce)

    def close(self):
        try:
            self.selector.close()
        finally:
            if self.socket is not None:
                self.socket.close()


def serve_tls_fixture(context, confirmed, worker, issuer, peer, *, worker_uid, issuer_uid, peer_uid,
                      fixture_certificate, cancelled, _identity_scope=None, _verify_identity=None,
                      _before_exchange=None):
    """Collect approved synthetic pages with peer identity, TLS and bounded I/O."""
    result = {'status': 'TLS_FIXTURE_STOPPED', 'stop': None, 'requests': 0,
              'completed_operations': 0, 'signed_requests': 0, 'grants': 0, 'tls_sessions': 0,
              'authenticated_fixture_replies': 0, 'actual_dispatch': False, 'live_admission': 'DENIED'}
    channel = None
    try:
        _require(pilot._valid_roles(worker_uid, issuer_uid) and type(peer_uid) is int
                 and 0 < peer_uid < 2**32 - 1 and peer_uid not in (os.geteuid(), worker_uid, issuer_uid)
                 and all(execution._verified_peer(conn, uid)
                         for conn, uid in ((worker, worker_uid), (issuer, issuer_uid), (peer, peer_uid))),
                 'TLS_FIXTURE_PEERS_UNVERIFIED')
        review = pilot._review(context)
        _require(type(confirmed) is str and confirmed == review.digest, 'TLS_FIXTURE_APPROVAL_MISMATCH')
        window = pilot._Window(review.lease, cancelled)
        host = transport.expected_transport(review.plan)['endpoint'].removeprefix('https://')
        identity = {}
        if _verify_identity is not None:
            identity = {'identity_scope': _identity_scope, 'verify_identity': _verify_identity}
        sign = signed._signer(review, issuer, result, **identity)
        channel = _Channel(peer, fixture_certificate, host)

        def retrieve(intent, active, deadline):
            _require(result['requests'] <= MAX_FIXTURE_PAGES, 'TLS_FIXTURE_PAGE_LIMIT')
            if _verify_identity is not None:
                active, (headers, body) = sign(intent, active, deadline)
            if _before_exchange is not None:
                _before_exchange(active, deadline)
            if channel.socket is None:
                channel.start(active, deadline)
                result['tls_sessions'] += 1
            if _verify_identity is None:
                active, (headers, body) = sign(intent, active, deadline)
            status, response = channel.exchange(active, deadline, headers, body)
            result['authenticated_fixture_replies'] += 1
            return active, status, response

        sdk._serve(review, worker, None, window, result, retrieve=retrieve)
        result['status'] = 'TLS_FIXTURE_COMPLETE'
    except PlanError as exc:
        result['stop'] = str(exc)
    except ssl.SSLCertVerificationError:
        result['stop'] = 'TLS_FIXTURE_CERTIFICATE_REJECTED'
    except (OSError, EOFError):
        result['stop'] = 'TLS_FIXTURE_IO_FAILED'
    except Exception:
        result['stop'] = 'TLS_FIXTURE_FAILED'
    finally:
        if channel is not None:
            channel.close()
        for connection in (worker, issuer, peer):
            if type(connection) is socket.socket:
                connection.close()
    return result
