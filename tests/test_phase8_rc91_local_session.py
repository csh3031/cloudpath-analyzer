from datetime import datetime, timezone
import json
import socket
import threading

import pytest

from scripts import collector_approval_authority as authority
from scripts import collector_egress_supervisor as supervisor
from scripts import collector_local_session as local_session
from scripts.collector_plan import PlanError
from test_phase8_rc83_signed_fixture import receive_frame, send_frame
from test_phase8_rc88_egress_supervisor import control

ISSUER = 22160


def fixture_session(expires):
    return {'Version':1,'AccessKeyId':'SYNTHETIC-'+'a'*20,
            'SecretAccessKey':'synthetic-key-'+'b'*64,'SessionToken':'synthetic-token-'+'c'*64,
            'Expiration':datetime.fromtimestamp(expires,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}


@pytest.fixture
def signing(monkeypatch):
    seen = []

    def sign(endpoint,region,session):
        seen.append((endpoint,region,session['Version']))

    monkeypatch.setattr(local_session,'_check_signature',sign)
    return seen


def local_issuer(control, monkeypatch, transform=None, *, expires=None, trusted=True):
    conn, peer = socket.socketpair()
    control.clients.add(conn)
    original = supervisor.execution._verified_peer
    monkeypatch.setattr(supervisor.execution,'_verified_peer',
                        lambda sock,uid: (trusted and uid==ISSUER) if sock is conn else original(sock,uid))
    challenges, errors = [], []
    expiry = control.ctx['lease']['expires_at'] if expires is None else expires

    def provide():
        with peer:
            try:
                challenge = json.loads(receive_frame(peer))
                challenges.append((challenge,list(control.calls)))
                grant = {**challenge,'session':fixture_session(expiry)}
                if transform is not None:
                    transform(grant)
                send_frame(peer,authority.canonical(grant))
            except EOFError:
                pass
            except Exception as exc:
                errors.append(exc)

    thread = threading.Thread(target=provide,daemon=True)
    control.threads.append(thread)
    thread.start()
    return conn,challenges,errors,thread


def test_approval_precedes_handoff_and_signing_keeps_policy_closed(control,monkeypatch,signing):
    assert control.perform('operator','ISSUE')=='READY'
    expiry = control.ctx['lease']['expires_at']-9
    conn,seen,errors,thread=local_issuer(control,monkeypatch,expires=expiry)
    with control.run() as job:
        result=job.check_local_session(conn,issuer_uid=ISSUER)
    thread.join(2)
    assert not errors and len(seen)==1
    challenge, calls_before = seen[0]
    assert challenge['approval_sha256']==control.confirmed and challenge['identity_scope_sha256']==control.scope
    assert calls_before==[('worker','CONSUME'),('worker','CHECK_ACTIVE')]
    assert control.calls==calls_before+[('worker','CHECK_ACTIVE')]
    assert result=={'status':'LOCAL_SESSION_HANDOFF_VERIFIED','approval_sha256':control.confirmed,
                    'effective_expiry':expiry,'synthetic_sts_signature':'VERIFIED','live_admission':'DENIED',
                    'actual_dispatch':False}
    assert signing==[('https://sts.ap-northeast-2.amazonaws.com','ap-northeast-2',1)]
    assert control.policy.updates==[] and control.policy.until is None


def test_approval_window_bounds_a_longer_session(control,monkeypatch,signing):
    assert control.perform('operator','ISSUE')=='READY'
    approval_end=control.ctx['lease']['expires_at']
    conn,_,errors,thread=local_issuer(control,monkeypatch,expires=approval_end+300)
    with control.run() as job:
        assert job.check_local_session(conn,issuer_uid=ISSUER)['effective_expiry']==approval_end
    thread.join(2)
    assert not errors and len(signing)==1


@pytest.mark.parametrize('trusted,expected',(
    (True,'EGRESS_GRANT_UNCONFIRMED'),
    (False,'LOCAL_SESSION_PEER_UNVERIFIED'),
))
def test_issuer_does_not_receive_challenge_on_invalid_peer_or_approval(control,monkeypatch,signing,trusted,expected):
    conn,seen,errors,thread=local_issuer(control,monkeypatch,trusted=trusted)
    with control.run() as job, pytest.raises(PlanError,match=f'^{expected}$'):
        job.check_local_session(conn,issuer_uid=ISSUER)
    thread.join(2)
    assert not seen and not errors and not signing and not control.policy.updates
    assert control.calls==([('worker','CONSUME')] if trusted else [])


@pytest.mark.parametrize('key,value,error',(
    ('nonce','0'*32,'LOCAL_SESSION_GRANT_SCOPE'),
    ('approval_sha256','0'*64,'LOCAL_SESSION_GRANT_SCOPE'),
    ('identity_scope_sha256','0'*64,'LOCAL_SESSION_GRANT_SCOPE'),
    ('lease_id','synthetic-other','LOCAL_SESSION_GRANT_SCOPE'),
    ('unexpected',None,'LOCAL_SESSION_GRANT_SHAPE'),
))
def test_wrong_job_binding_stops_before_signing(control,monkeypatch,signing,key,value,error):
    assert control.perform('operator','ISSUE')=='READY'
    conn,_,errors,thread=local_issuer(control,monkeypatch,lambda grant:grant.update({key:value}))
    with control.run() as job, pytest.raises(PlanError,match=f'^{error}$'):
        job.check_local_session(conn,issuer_uid=ISSUER)
    thread.join(2)
    assert not errors and not signing and not control.policy.updates


@pytest.mark.parametrize('key,value,error',(
    ('Version',True,'LOCAL_SESSION_FIXTURE_ONLY'),
    ('AccessKeyId','ASIA'+'A'*16,'LOCAL_SESSION_FIXTURE_ONLY'),
    ('Expiration','2000-01-01T00:00:00Z','PILOT_LEASE_EXPIRED'),
    ('Expiration','2026-02-31T00:00:00Z','LOCAL_SESSION_EXPIRATION'),
    ('extra',True,'LOCAL_SESSION_FIELDS'),
))
def test_reject_real_shaped_expired_or_bad_session(control,monkeypatch,signing,key,value,error):
    assert control.perform('operator','ISSUE')=='READY'
    conn,_,errors,thread=local_issuer(control,monkeypatch,lambda grant:grant['session'].update({key:value}))
    with control.run() as job, pytest.raises(PlanError,match=f'^{error}$'):
        job.check_local_session(conn,issuer_uid=ISSUER)
    thread.join(2)
    assert not errors and not signing and not control.policy.updates


def test_revoke_while_awaiting_issuer_stops_signing(control,monkeypatch,signing):
    assert control.perform('operator','ISSUE')=='READY'
    granted, answer = threading.Event(), threading.Event()

    def hold(_):
        granted.set()
        assert answer.wait(2)

    conn,seen,_,thread=local_issuer(control,monkeypatch,hold)
    errors = []
    with control.run() as job:
        def check():
            try:
                job.check_local_session(conn,issuer_uid=ISSUER)
            except PlanError as exc:
                errors.append(str(exc))
        runner=threading.Thread(target=check)
        runner.start()
        try:
            assert granted.wait(2)
            assert job.cancel(control.connect('operator'))=='REVOKED'
        finally:
            answer.set()
            runner.join(3)
    thread.join(2)
    assert not runner.is_alive() and seen and errors==['PILOT_CANCELLED']
    assert not signing and not control.policy.updates


def test_consumed_approval_cannot_request_a_second_handoff(control,monkeypatch,signing):
    assert control.perform('operator','ISSUE')=='READY'
    conn,_,errors,thread=local_issuer(control,monkeypatch)
    with control.run() as job:
        assert job.check_local_session(conn,issuer_uid=ISSUER)['actual_dispatch'] is False
    thread.join(2)
    assert not errors
    control.cancelled=threading.Event()
    second,seen,errors,thread=local_issuer(control,monkeypatch)
    with control.run() as job, pytest.raises(PlanError,match='^EGRESS_GRANT_UNCONFIRMED$'):
        job.check_local_session(second,issuer_uid=ISSUER)
    thread.join(2)
    assert not seen and not errors and len(signing)==1
