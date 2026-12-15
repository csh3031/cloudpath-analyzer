"""Validate a local STS reply fixture before the existing EC2 TLS fixture path.

The supplied identity is simulated evidence. This module does not open a
connection, obtain a session, or authorize a live request.
"""
from hashlib import sha256
import socket

from scripts import collector_approval_authority as authority
from scripts import collector_runtime_pilot as pilot
from scripts import collector_tls_fixture as tls
from scripts import collector_transport_contract as transport
from scripts.collector_plan import PlanError, _match, _require, _shape

SCHEMA = 'cloudpath-collector-sts-fixture-v1'
EVIDENCE_FIELDS = frozenset(('schema', 'endpoint', 'http_status', 'result'))
RESULT_FIELDS = frozenset(('Account', 'Arn', 'UserId'))
CALLER_FIELDS = frozenset(('mode', 'account', 'arn'))


def _scope(review, expected_role_id):
    _require(_match(expected_role_id, r'AROA[A-Z0-9]{8,60}'), 'STS_FIXTURE_APPROVED_ROLE_ID')
    regional = transport.expected_transport(review.plan)
    endpoint = f"https://sts.{regional['signing_region']}.amazonaws.com"
    material = {'schema': SCHEMA, 'ec2_approval_sha256': review.digest,
                'endpoint': endpoint, 'approved_role_id': expected_role_id}
    return endpoint, sha256(authority.canonical(material)).hexdigest()


def preview_sts_fixture(context, expected_role_id):
    """Identify the synthetic STS scope before local confirmation."""
    endpoint, digest = _scope(pilot._review(context), expected_role_id)
    return {'scope_sha256': digest, 'endpoint': endpoint, 'live_admission': 'DENIED'}


def _verify_reply(review, caller, expected_role_id, endpoint, evidence):
    _shape(evidence, EVIDENCE_FIELDS, 'STS_FIXTURE_EVIDENCE_SHAPE')
    evidence = evidence.copy()
    _require(type(evidence['schema']) is str and evidence['schema'] == SCHEMA
             and type(evidence['endpoint']) is str and evidence['endpoint'] == endpoint,
             'STS_FIXTURE_ENDPOINT')
    _require(type(evidence['http_status']) is int and evidence['http_status'] == 200,
             'STS_FIXTURE_HTTP_STATUS')
    reply = evidence['result']
    _shape(reply, RESULT_FIELDS, 'STS_FIXTURE_RESULT_SHAPE')
    reply = reply.copy()
    _require(type(reply['Account']) is str and reply['Account'] == review.plan['account'],
             'STS_FIXTURE_ACCOUNT_MISMATCH')
    arn = caller['arn']
    _require(type(reply['Arn']) is str and reply['Arn'] == arn, 'STS_FIXTURE_ROLE_MISMATCH')
    session_name = arn.rsplit('/', 1)[1]
    _require(type(reply['UserId']) is str and reply['UserId'] == f'{expected_role_id}:{session_name}',
             'STS_FIXTURE_SESSION_MISMATCH')


def _review_sts_scope(context, confirmed, sts_scope, expected_role_id):
    _shape(context, pilot.CONTEXT_FIELDS, 'PILOT_CONTEXT')
    caller = context['caller']
    _shape(caller, CALLER_FIELDS, 'MOCK_CALLER_SHAPE')
    caller = caller.copy()
    context = {**context, 'caller': caller}
    review = pilot._review(context)
    _require(type(confirmed) is str and confirmed == review.digest, 'STS_FIXTURE_EC2_APPROVAL')
    endpoint, digest = _scope(review, expected_role_id)
    _require(type(sts_scope) is str and sts_scope == digest, 'STS_FIXTURE_SCOPE_CHANGED')
    return context, caller, review, endpoint, digest


def serve_sts_checked_fixture(context, confirmed, sts_scope, expected_role_id, evidence,
                              worker, issuer, peer, *, worker_uid, issuer_uid, peer_uid,
                              fixture_certificate, cancelled):
    """Check the projected mock STS reply before opening the existing fixture path."""
    try:
        context, caller, review, endpoint, _ = _review_sts_scope(
            context, confirmed, sts_scope, expected_role_id)
        window = pilot._Window(review.lease, cancelled)
        _verify_reply(review, caller, expected_role_id, endpoint, evidence)
        window.check()
        result = tls.serve_tls_fixture(
            context, confirmed, worker, issuer, peer,
            worker_uid=worker_uid, issuer_uid=issuer_uid, peer_uid=peer_uid,
            fixture_certificate=fixture_certificate, cancelled=cancelled)
        return {**result, 'identity_fixture': 'MATCHED'}
    except PlanError as exc:
        return {'status': 'STS_FIXTURE_STOPPED', 'stop': str(exc), 'identity_fixture': 'REJECTED',
                'requests': 0, 'tls_sessions': 0, 'actual_dispatch': False, 'live_admission': 'DENIED'}
    finally:
        for conn in (worker, issuer, peer):
            if type(conn) is socket.socket:
                conn.close()


def serve_grant_bound_sts_fixture(context, confirmed, sts_scope, expected_role_id,
                                  worker, issuer, peer, *, worker_uid, issuer_uid,
                                  peer_uid, fixture_certificate, cancelled, _before_exchange=None):
    """Verify synthetic caller evidence in the grant used for EC2 signing."""
    try:
        context, caller, review, endpoint, digest = _review_sts_scope(
            context, confirmed, sts_scope, expected_role_id)

        def verify_identity(evidence):
            _verify_reply(review, caller, expected_role_id, endpoint, evidence)

        result = tls.serve_tls_fixture(
            context, confirmed, worker, issuer, peer,
            worker_uid=worker_uid, issuer_uid=issuer_uid, peer_uid=peer_uid,
            fixture_certificate=fixture_certificate, cancelled=cancelled,
            _identity_scope=digest, _verify_identity=verify_identity,
            _before_exchange=_before_exchange)
        return {**result, 'identity_fixture': 'MATCHED' if result['grants'] else 'UNVERIFIED'}
    except PlanError as exc:
        return {'status': 'STS_FIXTURE_STOPPED', 'stop': str(exc), 'identity_fixture': 'UNVERIFIED',
                'requests': 0, 'tls_sessions': 0, 'actual_dispatch': False, 'live_admission': 'DENIED'}
    finally:
        for conn in (worker, issuer, peer):
            if type(conn) is socket.socket:
                conn.close()
