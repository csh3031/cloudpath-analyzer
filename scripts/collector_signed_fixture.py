"""Sign approved synthetic EC2 requests in memory inside the local Collector.

The issuer attests lease metadata over a connected Unix stream. The SDK uses
locally derived synthetic values. This module has no credential provider or network sender.
"""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
import secrets
import selectors
import socket
from urllib.parse import urlencode

from scripts import collector_approval_authority as authority
from scripts import collector_offline_execution as execution
from scripts import collector_runtime_pilot as pilot
from scripts import collector_sdk_fixture as sdk
from scripts import collector_transport_contract as transport
from scripts.collector_mock_process import _unique
from scripts.collector_plan import PlanError, _require, _shape

SCHEMA = 'cloudpath-collector-synthetic-signing-v1'
GRANT_LIMIT = 1024
CONTENT_TYPE = 'application/x-www-form-urlencoded; charset=utf-8'
SIGNED_HEADERS = 'content-type;host;x-amz-date;x-amz-security-token'
WIRE_FIELDS = frozenset(('endpoint', 'method', 'operation', 'form'))


def _attest(review, issuer, window, deadline, *, identity_scope=None, verify_identity=None):
    challenge = {
        'schema': SCHEMA,
        'approval_sha256': review.digest,
        'lease_id': review.lease['lease_id'],
        'nonce': secrets.token_hex(16),
    }
    fields = challenge.keys() | {'issued_at', 'expires_at'}
    if verify_identity is not None:
        challenge['identity_scope_sha256'] = identity_scope
        fields |= {'identity_scope_sha256', 'identity'}
    issuer.setblocking(False)
    with selectors.DefaultSelector() as selector:
        selector.register(issuer, selectors.EVENT_WRITE)
        pilot._send_frame(issuer, selector, authority.canonical(challenge), window, deadline)
        raw = pilot._read_frame(issuer, selector, window, deadline, minimum=1, maximum=GRANT_LIMIT)
    try:
        grant = json.loads(raw.decode('ascii'), object_pairs_hook=_unique)
        _shape(grant, fields, 'SIGNING_GRANT_SHAPE')
        _require(authority.canonical(grant) == raw, 'SIGNING_GRANT_ENCODING')
    except PlanError:
        raise
    except (ValueError, RecursionError):
        raise PlanError('SIGNING_GRANT_ENCODING') from None
    _require(all(grant[key] == value for key, value in challenge.items()), 'SIGNING_GRANT_SCOPE')
    issued, expires = grant['issued_at'], grant['expires_at']
    _require(type(issued) is int and type(expires) is int
             and review.lease['issued_at'] <= issued < expires <= review.lease['expires_at'],
             'SIGNING_GRANT_WINDOW')
    narrowed = pilot._Window(grant, window.cancelled)
    narrowed.deadline = min(window.deadline, narrowed.deadline)
    narrowed.wait(deadline)
    if verify_identity is not None:
        verify_identity(grant['identity'])
        narrowed.wait(deadline)
    return narrowed, sha256(b'cloudpath-synthetic-test-values\0' + raw).hexdigest()


def _sign_in_memory(intent, expected, seed):
    # The SDK codec has already checked the action, exact VPC filter and token.
    _shape(intent, WIRE_FIELDS, 'SIGNING_WIRE_SCOPE')
    endpoint = expected['endpoint']
    _require(intent['endpoint'] == endpoint and intent['method'] == 'POST', 'SIGNING_WIRE_SCOPE')
    try:
        import botocore
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.credentials import Credentials

        _require(botocore.__version__ == sdk.SDK_VERSION, 'SIGNING_SDK_VERSION')
        access = 'SYNTHETIC-' + seed[:20]
        token = 'synthetic-token-' + seed
        credentials = Credentials(access, 'synthetic-key-' + seed, token)
        host = endpoint.removeprefix('https://')
        body = urlencode(intent['form']).encode('ascii')
        timestamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        headers = {'Content-Type': CONTENT_TYPE, 'Host': host,
                   'X-Amz-Date': timestamp, 'X-Amz-Security-Token': token}
        request = AWSRequest(method='POST', url=endpoint + '/', data=body, headers=headers)
        request.context['timestamp'] = timestamp
        signer = SigV4Auth(credentials, expected['signing_service'], expected['signing_region'])
        # Use the pinned SDK primitives without add_auth's canonical-request logging.
        to_sign = signer.string_to_sign(request, signer.canonical_request(request))
        signature = signer.signature(to_sign, request)
        signer._inject_signature_to_request(request, signature)
        scope = f"{timestamp[:8]}/{expected['signing_region']}/{expected['signing_service']}/aws4_request"
        prefix = f'AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={SIGNED_HEADERS}, Signature='
        expected_headers = headers | {'Authorization': prefix + signature}
        _require(re.fullmatch(r'[0-9a-f]{64}', signature) is not None
                 and request.method == 'POST' and request.url == endpoint + '/' and request.body == body
                 and dict(request.headers.items()) == expected_headers, 'SIGNING_RESULT_SCOPE')
        return expected_headers, body
    except PlanError:
        raise
    except Exception:
        raise PlanError('SIGNING_SDK_FAILED') from None


def _signer(review, issuer, result, **identity):
    expected = transport.expected_transport(review.plan)
    seed = None

    def sign_fixture(intent, active, deadline):
        nonlocal seed
        if seed is None:
            active, seed = _attest(review, issuer, active, deadline, **identity)
            issuer.close()
            result['grants'] += 1
        active.wait(deadline)
        signed = _sign_in_memory(intent, expected, seed)
        active.wait(deadline)
        result['signed_requests'] += 1
        return active, signed

    return sign_fixture


def serve_signed_fixture(context, confirmed, fixtures, worker, issuer, *, worker_uid, issuer_uid, cancelled):
    """Serve fixture pages only after in-memory signing within the local lease."""
    result = {'status': 'SIGNED_FIXTURE_STOPPED', 'stop': None, 'requests': 0,
              'completed_operations': 0, 'signed_requests': 0, 'grants': 0,
              'actual_dispatch': False, 'live_admission': 'DENIED'}
    try:
        _require(worker is not issuer and pilot._valid_roles(worker_uid, issuer_uid)
                 and execution._verified_peer(worker, worker_uid)
                 and execution._verified_peer(issuer, issuer_uid), 'SIGNING_PEERS_UNVERIFIED')
        review = pilot._review(context)
        _require(type(confirmed) is str and confirmed == review.digest, 'SIGNING_APPROVAL_MISMATCH')
        checked = sdk._pages(fixtures, review.plan['operations'])
        window = pilot._Window(review.lease, cancelled)
        sign = _signer(review, issuer, result)

        def sign_fixture(intent, active, deadline):
            active, _ = sign(intent, active, deadline)
            return active

        sdk._serve(review, worker, checked, window, result, sign_fixture=sign_fixture)
        result['status'] = 'SIGNED_FIXTURE_COMPLETE'
    except PlanError as exc:
        result['stop'] = str(exc)
    except Exception:
        result['stop'] = 'SIGNED_FIXTURE_FAILED'
    finally:
        for connection in (worker, issuer):
            if type(connection) is socket.socket:
                connection.close()
    return result
