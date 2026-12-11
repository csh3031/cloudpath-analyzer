from concurrent.futures import ThreadPoolExecutor
import json
import os
import socket
import threading
import time

import pytest

from scripts import collector_approval_authority as authority
from scripts import collector_egress_supervisor as supervisor
from scripts import collector_runtime_pilot as pilot
from scripts import collector_sts_fixture as sts
from scripts.collector_plan import PlanError
from test_phase8_rc81_collector_runtime import context
from test_phase8_rc82_sdk_fixture import request, setup_fake_parser, xml
from test_phase8_rc83_signed_fixture import receive_frame, send_frame
from test_phase8_rc85_sts_fixture import ROLE_ID, identity


class Policy:
    def __init__(self):
        self.until = None
        self.updates = []
        self.clear_calls = 0
        self.fail_replace = False
        self.fail_clear = False

    def replace_until(self, deadline):
        self.until = deadline
        self.updates.append(deadline)
        if self.fail_replace:
            raise OSError('synthetic ambiguous update')

    def clear(self):
        self.clear_calls += 1
        if self.fail_clear:
            raise OSError('synthetic failed clear')
        self.until = None


class Fixture:
    def __init__(self, tmp_path, monkeypatch):
        self.root = tmp_path / 'gate'
        self.root.mkdir(mode=0o700)
        self.state = tmp_path / 'authority'
        self.state.mkdir(mode=0o700)
        self.authority_uid, *ids = [uid for uid in range(21910, 21915) if uid != os.geteuid()][:4]
        self.roles = dict(zip(authority.ROLES, ids, strict=True))
        authority.initialize(self.state, self.roles)
        self.ctx = context(['describe-vpcs'])
        self.confirmed = pilot.preview(self.ctx)['approval_sha256']
        self.scope = sts.preview_sts_fixture(self.ctx, ROLE_ID)['scope_sha256']
        self.cancelled = threading.Event()
        self.policy = Policy()
        self.calls = []
        self.threads = []
        self.clients = set()
        self.uncertain = set()
        monkeypatch.setattr(supervisor.execution, '_verified_peer',
                            lambda conn, uid: (conn in self.clients and uid == self.authority_uid))

    def perform(self, role, action):
        return authority.transition(self.state, self.roles, self.roles[role],
                                    authority.request_bytes(action, self.confirmed))

    def connect(self, role):
        client, server = socket.socketpair()
        self.clients.add(client)

        def reply():
            with server:
                raw = bytearray()
                while part := server.recv(1024):
                    raw.extend(part)
                action = json.loads(raw)['action']
                self.calls.append((role, action))
                status = authority.transition(self.state, self.roles, self.roles[role], bytes(raw))
                if action not in self.uncertain:
                    server.sendall(authority.canonical({'status': status, 'live_admission': 'DENIED'}))

        thread = threading.Thread(target=reply, daemon=True)
        self.threads.append(thread)
        thread.start()
        return client

    def run(self):
        return supervisor.supervise(
            self.root, self.ctx, self.confirmed, self.scope, ROLE_ID,
            worker_connection=lambda: self.connect('worker'), authority_uid=self.authority_uid,
            policy=self.policy, cancelled=self.cancelled)

    def window(self):
        return pilot._Window(self.ctx['lease'], self.cancelled)


@pytest.fixture
def control(tmp_path, monkeypatch):
    yield_value = Fixture(tmp_path, monkeypatch)
    yield yield_value
    assert all(conn.fileno() < 0 for conn in yield_value.clients)
    for thread in yield_value.threads:
        thread.join(3)
        assert not thread.is_alive()


@pytest.mark.parametrize('state', ('unissued', 'consumed', 'revoked'))
def test_startup_clears_stale_kernel_policy_without_reopening_prior_approval(control, state):
    if state != 'unissued':
        assert control.perform('operator', 'ISSUE') == 'READY'
        action, role, want = (('CONSUME', 'worker', 'CONSUMED') if state == 'consumed'
                              else ('REVOKE', 'operator', 'REVOKED'))
        assert control.perform(role, action) == want
    control.policy.until = time.monotonic() + 4
    with control.run() as run:
        assert control.policy.until is None
        with pytest.raises(PlanError, match='^EGRESS_GRANT_UNCONFIRMED$'):
            run._before_exchange(control.window(), time.monotonic() + 10)
    assert control.policy.updates == [] and control.calls == [('worker', 'CONSUME')]


def test_refresh_uses_same_consumption_and_bounded_expiry(control):
    assert control.perform('operator', 'ISSUE') == 'READY'
    with control.run() as run:
        window = control.window()
        deadline = time.monotonic() + 1
        run._before_exchange(window, deadline)
        assert control.policy.until == deadline
        start = time.monotonic()
        run._before_exchange(window, start + 10)
        assert start < control.policy.until <= time.monotonic() + supervisor.MAX_POLICY_SECONDS
        assert len(control.policy.updates) == 2
        assert control.calls.count(('worker', 'CONSUME')) == 1
    assert control.policy.until is None and control.cancelled.is_set()


def test_early_operator_cancel_revokes_ready_approval_without_opening(control):
    assert control.perform('operator', 'ISSUE') == 'READY'
    with control.run() as run:
        assert run.cancel(control.connect('operator')) == 'REVOKED'
        with pytest.raises(PlanError, match='^EGRESS_RUN_CLOSED$'):
            run._before_exchange(None, 0)
    assert control.policy.updates == []
    assert control.perform('worker', 'CONSUME') == 'DENIED'


def test_unauthorized_cancel_has_no_policy_effect(control):
    assert control.perform('operator', 'ISSUE') == 'READY'
    with control.run() as run:
        run._before_exchange(control.window(), time.monotonic() + 10)
        before = control.policy.until
        assert run.cancel(control.connect('analyzer')) == 'DENIED'
        assert control.policy.until == before and not control.cancelled.is_set()


def test_cancel_waits_for_inflight_replace_and_prevents_late_refresh(control):
    entered = threading.Event()
    release = threading.Event()
    attempting_cancel = threading.Event()
    original_replace = control.policy.replace_until

    def blocked_replace(deadline):
        entered.set()
        assert release.wait(2)
        original_replace(deadline)

    def cancel(run):
        conn = control.connect('operator')
        attempting_cancel.set()
        return run.cancel(conn)

    control.policy.replace_until = blocked_replace
    assert control.perform('operator', 'ISSUE') == 'READY'
    with control.run() as run, ThreadPoolExecutor(2) as pool:
        current = pool.submit(run._before_exchange, control.window(), time.monotonic() + 10)
        try:
            assert entered.wait(2)
            cancellation = pool.submit(cancel, run)
            assert attempting_cancel.wait(2)
            assert not cancellation.done()
        finally:
            release.set()
        current.result(timeout=3)
        assert cancellation.result(timeout=3) == 'REVOKED'
        assert control.policy.until is None and control.cancelled.is_set()
        with pytest.raises(PlanError, match='^EGRESS_RUN_CLOSED$'):
            run._before_exchange(None, 0)
    assert len(control.policy.updates) == 1
    assert control.perform('worker', 'CHECK_ACTIVE') == 'DENIED'


def test_external_cancellation_during_replace_is_detected_before_tls(control):
    original_replace = control.policy.replace_until

    def racing_replace(deadline):
        original_replace(deadline)
        assert control.perform('operator', 'CANCEL') == 'REVOKED'

    control.policy.replace_until = racing_replace
    assert control.perform('operator', 'ISSUE') == 'READY'
    with control.run() as run:
        with pytest.raises(PlanError, match='^EGRESS_GRANT_INACTIVE$'):
            run._before_exchange(control.window(), time.monotonic() + 10)
        assert control.policy.until is None and control.cancelled.is_set()


@pytest.mark.parametrize('action', ('CONSUME', 'CHECK_ACTIVE'))
def test_uncertain_worker_reply_never_opens_policy(control, action):
    control.uncertain.add(action)
    assert control.perform('operator', 'ISSUE') == 'READY'
    with control.run() as run:
        with pytest.raises(PlanError, match='^EGRESS_GRANT_'):
            run._before_exchange(control.window(), time.monotonic() + 10)
    assert control.policy.updates == [] and control.policy.until is None
    assert control.perform('worker', 'CONSUME') == 'DENIED'


def test_uncertain_cancel_closes_without_acknowledging_success(control):
    assert control.perform('operator', 'ISSUE') == 'READY'
    control.uncertain.add('CANCEL')
    with control.run() as run:
        run._before_exchange(control.window(), time.monotonic() + 10)
        with pytest.raises(PlanError, match='^EGRESS_CANCEL_UNCONFIRMED$'):
            run.cancel(control.connect('operator'))
        assert control.policy.until is None and control.cancelled.is_set()
    assert control.perform('worker', 'CHECK_ACTIVE') == 'DENIED'


def test_partial_policy_failure_stops_run_and_clears(control):
    assert control.perform('operator', 'ISSUE') == 'READY'
    with control.run() as run:
        control.policy.fail_replace = True
        with pytest.raises(OSError):
            run._before_exchange(control.window(), time.monotonic() + 10)
        assert control.policy.until is None and control.cancelled.is_set()
        with pytest.raises(PlanError, match='^EGRESS_RUN_CLOSED$'):
            run._before_exchange(None, 0)


def test_failed_clear_is_reported_and_final_cleanup_retries(control):
    assert control.perform('operator', 'ISSUE') == 'READY'
    with control.run() as run:
        run._before_exchange(control.window(), time.monotonic() + 10)
        control.policy.fail_clear = True
        with pytest.raises(PlanError, match='^EGRESS_POLICY_CLEAR_UNCERTAIN$'):
            run.cancel(control.connect('operator'))
        assert control.cancelled.is_set()
        assert control.policy.until <= time.monotonic() + supervisor.MAX_POLICY_SECONDS
        with pytest.raises(PlanError, match='^EGRESS_RUN_CLOSED$'):
            run._before_exchange(None, 0)
        control.policy.fail_clear = False
    assert control.policy.clear_calls == 3
    assert control.policy.until is None


def test_unverified_initial_clear_cannot_consume_a_grant(control):
    assert control.perform('operator', 'ISSUE') == 'READY'
    control.policy.fail_clear = True
    with pytest.raises(PlanError, match='^EGRESS_POLICY_CLEAR_UNCERTAIN$'), control.run():
        pytest.fail('policy startup allowed despite unconfirmed cleanup')
    assert not control.calls and control.policy.updates == []
    assert control.perform('worker', 'CONSUME') == 'CONSUMED'


def test_second_controller_cannot_mutate_policy_held_by_first(control):
    assert control.perform('operator', 'ISSUE') == 'READY'
    with control.run() as run:
        run._before_exchange(control.window(), time.monotonic() + 10)
        before = control.policy.until
        with pytest.raises(PlanError, match='^MOCK_RUN_LOCK_BUSY$'), control.run():
            pytest.fail('ownership lock was not enforced')
        assert control.policy.until == before and not control.cancelled.is_set()


@pytest.mark.parametrize('bad_identity', (False, True))
def test_supervised_transport_installs_only_after_signed_identity(control, monkeypatch, bad_identity):
    assert control.perform('operator', 'ISSUE') == 'READY'
    setup_fake_parser(monkeypatch)
    tls = sts.tls
    local, remote = zip(*(socket.socketpair() for _ in range(3)), strict=True)
    simulated_uids = dict(zip(local, (21902, 21903, 21904), strict=True))
    verify_broker = supervisor.execution._verified_peer
    monkeypatch.setattr(tls.execution, '_verified_peer',
                        lambda conn, uid: simulated_uids.get(conn) == uid or verify_broker(conn, uid))
    signed = []

    def sign(intent, expected, seed):
        assert intent['endpoint'] == expected['endpoint']
        signed.append(seed)
        assert control.policy.until is None
        return {}, b'fixture'

    class Channel:
        socket = None

        def __init__(self, *args):
            pass

        def start(self, window, deadline):
            assert signed and control.policy.until > time.monotonic()
            self.socket = True

        def exchange(self, window, deadline, headers, body):
            assert control.policy.until > time.monotonic() and body == b'fixture'
            return 200, xml('DescribeVpcs')

        def close(self):
            pass

    monkeypatch.setattr(tls.signed, '_sign_in_memory', sign)
    monkeypatch.setattr(tls, '_Channel', Channel)
    client, issuer, peer = remote
    for conn in remote:
        conn.settimeout(3)
    try:
        with control.run() as run, ThreadPoolExecutor(1) as pool:
            future = pool.submit(run.serve, *local, worker_uid=21902, issuer_uid=21903,
                                 peer_uid=21904, fixture_certificate='synthetic')
            raw = authority.canonical({'schema': pilot.SCHEMA, 'approval_sha256': control.confirmed,
                                       'attempt': 1, 'request': request('describe-vpcs')})
            send_frame(client, raw)
            proof = identity(control.ctx)
            if bad_identity:
                proof['result']['UserId'] = ROLE_ID + ':unexpected'
            challenge = json.loads(receive_frame(issuer))
            lease = control.ctx['lease']
            send_frame(issuer, authority.canonical({**challenge, 'identity': proof,
                                                     'issued_at': lease['issued_at'],
                                                     'expires_at': lease['expires_at']}))
            if not bad_identity:
                assert receive_frame(client).startswith(b'P')
            else:
                assert client.recv(1) == b''
            result = future.result(timeout=4)
            assert control.policy.until is None
        assert not result['actual_dispatch'] and result['live_admission'] == 'DENIED'
        if bad_identity:
            assert result['stop'] == 'STS_FIXTURE_SESSION_MISMATCH'
            assert not control.calls and not signed and not control.policy.updates
        else:
            assert result['status'] == 'TLS_FIXTURE_COMPLETE'
            assert len(control.policy.updates) == 1
            assert control.calls == [('worker', 'CONSUME'), ('worker', 'CHECK_ACTIVE'), ('worker', 'CHECK_ACTIVE')]
    finally:
        for conn in (*local, *remote):
            conn.close()
