import socket
import threading
import time

import pytest

from scripts import collector_runtime_pilot as pilot
from scripts import collector_sts_fixture as sts
from scripts.collector_plan import PlanError
from test_phase8_rc81_collector_runtime import ACCOUNT, context

ROLE_ID = 'AROAABCDEFGHIJKLMNOPQ'
REGIONAL_ENDPOINT = 'https://sts.ap-northeast-2.amazonaws.com'


def identity(context):
    return {'schema': sts.SCHEMA, 'endpoint': REGIONAL_ENDPOINT, 'http_status': 200,
            'result': {'Account': ACCOUNT, 'Arn': context['caller']['arn'], 'UserId': ROLE_ID + ':fixture'}}


def exercise(monkeypatch, mutation, *, expired=False, canceled=False, replace_role=False,
             change_scope=False, change_approval=False):
    ctx = context(['describe-vpcs'], now=int(time.time())-61 if expired else None)
    scope = sts.preview_sts_fixture(ctx, ROLE_ID)
    confirmed = pilot.preview(ctx)['approval_sha256']
    assert scope['endpoint'] == REGIONAL_ENDPOINT
    locals_, remotes = zip(*(socket.socketpair() for _ in range(3)), strict=True)
    received = []

    def serve(context, confirmed, worker, issuer, peer, **kwargs):
        received.append((context, confirmed))
        peer.sendall(b'fixture-ec2')
        return {'status': 'TLS_FIXTURE_COMPLETE', 'requests': 1, 'tls_sessions': 1,
                'live_admission': 'DENIED', 'actual_dispatch': False}

    monkeypatch.setattr(sts.tls, 'serve_tls_fixture', serve)
    signal = threading.Event()
    if canceled:
        signal.set()
    proof = identity(ctx)
    try:
        if mutation is not None:
            key, value = mutation
            if key in proof['result']:
                proof['result'][key] = value
            else:
                proof[key] = value
        report = sts.serve_sts_checked_fixture(
            ctx, 'bad' if change_approval else confirmed,
            'bad' if change_scope else scope['scope_sha256'],
            'AROAOTHERROLEABCDEFGH' if replace_role else ROLE_ID,
            proof, *locals_, worker_uid=20002, issuer_uid=20003, peer_uid=20004,
            fixture_certificate='synthetic', cancelled=signal)
        traffic = []
        assert all(conn.fileno() == -1 for conn in locals_)
        for conn in remotes:
            conn.settimeout(1)
            traffic.append(conn.recv(32))
        assert report['actual_dispatch'] is False and report['live_admission'] == 'DENIED'
        assert ROLE_ID not in str(report) and ACCOUNT not in str(report)
        return report, received, traffic
    finally:
        for conn in (*locals_, *remotes):
            conn.close()


def test_matching_identity_reaches_existing_tls_path(monkeypatch):
    report, received, traffic = exercise(monkeypatch, None)
    assert report['identity_fixture'] == 'MATCHED'
    assert len(received) == 1 and traffic == [b'', b'', b'fixture-ec2']


@pytest.mark.parametrize('mutate,code', [
    (('Account','999999999999'), 'STS_FIXTURE_ACCOUNT_MISMATCH'),
    (('Account',0), 'STS_FIXTURE_ACCOUNT_MISMATCH'),
    (('Arn','arn:aws:iam::012345678901:root'), 'STS_FIXTURE_ROLE_MISMATCH'),
    (('Arn','arn:aws:sts::012345678901:assumed-role/Other/fixture'), 'STS_FIXTURE_ROLE_MISMATCH'),
    (('Arn','arn:aws:sts::012345678901:assumed-role/SyntheticCollector/other'), 'STS_FIXTURE_ROLE_MISMATCH'),
    (('UserId','AROAOTHERROLEABCDEFGH:fixture'), 'STS_FIXTURE_SESSION_MISMATCH'),
    (('UserId',ROLE_ID+':other'), 'STS_FIXTURE_SESSION_MISMATCH'),
    (('UserId',True), 'STS_FIXTURE_SESSION_MISMATCH'),
    (('endpoint','https://sts.amazonaws.com'), 'STS_FIXTURE_ENDPOINT'),
    (('endpoint','https://sts.ap-northeast-2.amazonaws.com:443'), 'STS_FIXTURE_ENDPOINT'),
    (('endpoint','https://sts.us-east-1.amazonaws.com'), 'STS_FIXTURE_ENDPOINT'),
    (('endpoint','https://sts.ap-northeast-2.amazonaws.com.invalid'), 'STS_FIXTURE_ENDPOINT'),
    (('schema','LIVE'), 'STS_FIXTURE_ENDPOINT'),
    (('http_status',403), 'STS_FIXTURE_HTTP_STATUS'),
    (('http_status',302), 'STS_FIXTURE_HTTP_STATUS'),
    (('http_status','200'), 'STS_FIXTURE_HTTP_STATUS'),
    (('result',{'Account':ACCOUNT}), 'STS_FIXTURE_RESULT_SHAPE'),
    (('result',{'credentials':'private-marker'}), 'STS_FIXTURE_RESULT_SHAPE'),
    (('unexpected',True), 'STS_FIXTURE_EVIDENCE_SHAPE'),
])
def test_mismatch_stops_before_ec2(monkeypatch, mutate, code):
    report, received, traffic = exercise(monkeypatch, mutate)
    assert report['stop'] == code and report['status'] == 'STS_FIXTURE_STOPPED'
    assert report['requests'] == report['tls_sessions'] == 0
    assert not received and traffic == [b'', b'', b'']
    assert 'private-marker' not in str(report)


@pytest.mark.parametrize('flags,code', [
    ({'expired':True}, 'PILOT_LEASE_EXPIRED'),
    ({'canceled':True}, 'PILOT_CANCELLED'),
    ({'replace_role':True}, 'STS_FIXTURE_SCOPE_CHANGED'),
    ({'change_scope':True}, 'STS_FIXTURE_SCOPE_CHANGED'),
    ({'change_approval':True}, 'STS_FIXTURE_EC2_APPROVAL'),
])
def test_scope_and_lease_fail_closed(monkeypatch, flags, code):
    report, received, traffic = exercise(monkeypatch, None, **flags)
    assert report['stop'] == code and not received
    assert traffic == [b'', b'', b'']


@pytest.mark.parametrize('bad_role', ['IAM-role','AROAloWerCase', 'AROA'+('A'*61), None])
def test_review_rejects_invalid_immutable_role_id(bad_role):
    with pytest.raises(PlanError, match='STS_FIXTURE_APPROVED_ROLE_ID'):
        sts.preview_sts_fixture(context(['describe-vpcs']), bad_role)
