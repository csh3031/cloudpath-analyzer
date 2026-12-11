"""One-job supervisor for a synthetic Collector and a trusted lease backend.

The launcher owns the protected lock root, the namespace, and the connected
authority sockets. The policy backend has only two synchronous operations:
replace the fixed synthetic exception by a kernel-timed permit expiring by
the supplied monotonic deadline, or clear and verify its removal. It must
never queue a permit to take effect after the call returns. This supervisor
does not configure an interface, connect to an endpoint, or give live access.
"""
from contextlib import contextmanager
import os
import socket
import threading

from scripts import collector_approval_authority as authority
from scripts import collector_local_session as local_session
from scripts import collector_mock_run_lock as ownership
from scripts import collector_offline_execution as execution
from scripts import collector_runtime_pilot as pilot
from scripts import collector_sts_fixture as sts
from scripts.collector_plan import PlanError, _require

MAX_POLICY_SECONDS = 5.0


class _Run:
    def __init__(self, context, confirmed, sts_scope, role_id, worker_connection,
                 authority_uid, policy, cancelled):
        self._context = context
        self._confirmed = confirmed
        self._sts_scope = sts_scope
        self._role_id = role_id
        self._worker_connection = worker_connection
        self._authority_uid = authority_uid
        self._policy = policy
        self._cancelled = cancelled
        self._lock = threading.Lock()
        self._serving = False
        self._consumed = False
        self._closed = False
        self._policy_may_be_open = True

    def _broker(self, conn, action, expected):
        _require(type(conn) is socket.socket, 'EGRESS_AUTHORITY_CHANNEL')
        with conn:
            return execution._authority_reply(
                conn, self._authority_uid, authority.request_bytes(action, self._confirmed), expected)

    def _worker(self, action, expected):
        return self._broker(self._worker_connection(), action, expected)

    def _clear(self):
        if self._policy_may_be_open:
            try:
                self._policy.clear()
            except Exception:
                raise PlanError('EGRESS_POLICY_CLEAR_UNCERTAIN') from None
            self._policy_may_be_open = False

    def _stop(self):
        self._closed = True
        self._cancelled.set()
        self._clear()

    def close(self):
        with self._lock:
            self._stop()

    def cancel(self, operator_connection):
        """Accept a broker-authenticated cancellation and clear before returning."""
        with self._lock:
            try:
                action = 'CANCEL' if self._consumed else 'REVOKE'
                reply = self._broker(operator_connection, action, 'REVOKED')
            except BaseException:
                self._stop()
                raise
            if reply != 'DENIED':
                self._stop()
                _require(reply == 'REVOKED', 'EGRESS_CANCEL_UNCONFIRMED')
            return reply

    def _confirm_active(self, window, deadline):
        window.wait(deadline)
        if not self._consumed:
            _require(self._worker('CONSUME', 'CONSUMED') == 'CONSUMED',
                     'EGRESS_GRANT_UNCONFIRMED')
            self._consumed = True
        _require(self._worker('CHECK_ACTIVE', 'ACTIVE') == 'ACTIVE', 'EGRESS_GRANT_INACTIVE')

    def _before_exchange(self, window, deadline):
        with self._lock:
            _require(not self._closed, 'EGRESS_RUN_CLOSED')
            try:
                self._confirm_active(window, deadline)
                now = window.check()
                _require(now < deadline, 'PILOT_PAGE_TIMEOUT')
                self._policy_may_be_open = True
                self._policy.replace_until(min(now + MAX_POLICY_SECONDS, window.deadline, deadline))
                _require(self._worker('CHECK_ACTIVE', 'ACTIVE') == 'ACTIVE',
                         'EGRESS_GRANT_INACTIVE')
                window.wait(deadline)
            except BaseException:
                self._stop()
                raise

    def check_local_session(self, issuer, *, issuer_uid):
        """Verify one approved synthetic handoff while the outbound policy is closed."""
        claimed = False
        try:
            with self._lock:
                _require(not self._closed and not self._serving, 'EGRESS_RUN_ALREADY_USED')
                self._serving = claimed = True
                _require(pilot._valid_roles(self._authority_uid,issuer_uid)
                         and execution._verified_peer(issuer,issuer_uid), 'LOCAL_SESSION_PEER_UNVERIFIED')
                _, _, review, endpoint, identity_scope = sts._review_sts_scope(
                    self._context,self._confirmed,self._sts_scope,self._role_id)
                window = pilot._Window(review.lease,self._cancelled)
                deadline = window.check() + pilot.PAGE_DEADLINE_SECONDS
                self._confirm_active(window,deadline)
            active = local_session.check_issuer(issuer,review,identity_scope,endpoint,window,deadline)
            with self._lock:
                _require(not self._closed,'EGRESS_RUN_CLOSED')
                self._confirm_active(active,deadline)
                active.wait(deadline)
                return {'status':'LOCAL_SESSION_HANDOFF_VERIFIED','approval_sha256':review.digest,
                        'effective_expiry':active.expires,'synthetic_sts_signature':'VERIFIED',
                        'live_admission':'DENIED','actual_dispatch':False}
        except OSError:
            raise PlanError('LOCAL_SESSION_IO_FAILED') from None
        finally:
            if type(issuer) is socket.socket:
                issuer.close()
            if claimed:
                self.close()

    def serve(self, worker, issuer, peer, *, worker_uid, issuer_uid, peer_uid, fixture_certificate):
        """Run the fixed STS/TLS fixture once, with policy cleanup before return."""
        try:
            with self._lock:
                _require(not self._closed and not self._serving, 'EGRESS_RUN_ALREADY_USED')
                self._serving = True
        except BaseException:
            for conn in (worker, issuer, peer):
                if type(conn) is socket.socket:
                    conn.close()
            raise
        try:
            return sts.serve_grant_bound_sts_fixture(
                self._context, self._confirmed, self._sts_scope, self._role_id, worker, issuer, peer,
                worker_uid=worker_uid, issuer_uid=issuer_uid, peer_uid=peer_uid,
                fixture_certificate=fixture_certificate, cancelled=self._cancelled,
                _before_exchange=self._before_exchange)
        finally:
            self.close()


@contextmanager
def supervise(root, context, confirmed, sts_scope, expected_role_id, *, worker_connection,
              authority_uid, policy, cancelled):
    """Own one cooperating policy namespace per trusted root for a bound job.

    A trusted, bounded worker connection factory returns connected authority
    sockets. Send operator cancellation through the returned controller to
    serialize it with policy placement. Context inputs belong to the launcher
    through exit. The backend owns its kernel expiry and namespace lifetime.
    """
    _require(type(authority_uid) is int and 0 < authority_uid < 2**32-1
             and os.geteuid() not in (0, authority_uid), 'EGRESS_AUTHORITY_UID')
    _require(type(cancelled) is threading.Event, 'PILOT_CANCEL_SIGNAL')
    checked, _, review, _, _ = sts._review_sts_scope(context, confirmed, sts_scope, expected_role_id)
    with ownership.own(root):
        run = _Run(checked, review.digest, sts_scope, expected_role_id,
                   worker_connection, authority_uid, policy, cancelled)
        try:
            run._clear()
            pilot._Window(review.lease, cancelled)
            yield run
        finally:
            run.close()
