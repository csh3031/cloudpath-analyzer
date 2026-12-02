"""Durable synthetic revocation; no real credentials or external calls."""
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from scripts import collector_mock_ledger as ledger
from scripts import collector_mock_isolated as isolated
from scripts import collector_mock_recovery as recovery
from scripts import collector_mock_recovery_review as review
from scripts import collector_mock_run_lock as lock
from scripts.collector_plan import PlanError
from scripts.collector_mock_store import StoreError


@pytest.fixture
def root(tmp_path):
    p = tmp_path / 'ledger'
    p.mkdir(mode=0o700)
    return p


def op(root, action, now=1001, **kw):
    return ledger.transition(root, *isolated.context(), now, action, **kw)


def claimed(root):
    op(root, 'REGISTER')
    op(root, 'CLAIM')


def requested(root):
    return ledger.revocation_requested(root, *isolated.context())


def test_durable_request(root):
    claimed(root)
    assert requested(root) is False
    out = op(root, 'REQUEST_REVOCATION')
    assert out['state'] == 'REVOCATION_REQUESTED' and out['sequence'] == 3
    assert out['audit_sha256'] is None and out['actual_dispatch'] is False
    assert requested(root) is True
    assert op(root, 'INSPECT') == out


@pytest.mark.parametrize('action', ['REGISTER', 'CLAIM', 'REVOKE', 'ABANDON', 'REQUEST_REVOCATION', 'FINISH'])
def test_requested_terminal(root, action):
    claimed(root)
    op(root, 'REQUEST_REVOCATION')
    with pytest.raises(PlanError, match='LEDGER_STATE_DENIED'):
        op(root, action, 1002, **({'audit': isolated.fixed_audit()} if action == 'FINISH' else {}))
    assert requested(root)


@pytest.mark.parametrize('state', ['UNREGISTERED', 'READY', 'FINISHED', 'ABANDONED', 'REVOKED'])
def test_request_only_claimed(root, state):
    if state != 'UNREGISTERED': op(root, 'REGISTER')
    if state in ('FINISHED', 'ABANDONED'): op(root, 'CLAIM')
    if state == 'FINISHED': op(root, 'FINISH', 1002, audit=isolated.fixed_audit())
    if state == 'ABANDONED': op(root, 'ABANDON')
    if state == 'REVOKED': op(root, 'REVOKE')
    with pytest.raises(PlanError, match='LEDGER_STATE_DENIED'):
        op(root, 'REQUEST_REVOCATION', 1002)
    with pytest.raises(PlanError, match='ACTIVE_STATE_NOT_VERIFIED'):
        requested(root)


def test_cross_process_request(root):
    claimed(root)
    code = '''from pathlib import Path
import sys
from scripts import collector_mock_ledger as l
from scripts.collector_mock_supervisor import context
print(l.transition(Path(sys.argv[1]),*context(),1001,'REQUEST_REVOCATION')['state'])'''
    result = subprocess.run([sys.executable, '-B', '-c', code, str(root)],
                            cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=5)
    assert result.returncode == 0 and result.stdout.strip() == b'REVOCATION_REQUESTED'
    assert requested(root)


def test_finish_race(root):
    claimed(root)
    def perform(action):
        try:
            return op(root, action, 1002, **({'audit':isolated.fixed_audit()} if action=='FINISH' else {}))['state']
        except PlanError as exc:
            return str(exc)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(perform, ['FINISH', 'REQUEST_REVOCATION']))
    assert results.count('LEDGER_STATE_DENIED') == 1
    assert set(results) & {'REVOCATION_REQUESTED','FINISHED'} == {op(root,'INSPECT',1002)['state']}


def test_busy_poll_fails_closed(root):
    claimed(root)
    with ledger._locked(root):
        with pytest.raises(StoreError, match='REVOCATION_NOT_VERIFIED'):
            requested(root)


def test_partial_revocation_fails_closed(root):
    claimed(root)
    _, _, _, key = ledger._context(*isolated.context())
    f = root / f'{key}.3.json'
    f.write_bytes(b'{'); f.chmod(0o600)
    with pytest.raises(PlanError, match='LEDGER_RECORD_INVALID'): requested(root)
    with pytest.raises(PlanError, match='LEDGER_RECORD_INVALID'): op(root,'FINISH',1002,audit=isolated.fixed_audit())


def test_recovery_reports_request(root):
    with lock.own(root):
        claimed(root)
        op(root,'REQUEST_REVOCATION')
    result = review.review(root)
    assert result['status']=='REVIEW_REQUIRED' and result['ledger_state']=='REVOCATION_REQUESTED'
    assert result['cleanup_authorized'] is False and result['process_liveness']=='NOT_VERIFIED'
    assert result['approval_reissued'] is False


def test_poll_observes_request(root):
    claimed(root)
    cancel = isolated._DurableCancellation(root, threading.Event())
    assert cancel.is_set() is False
    op(root,'REQUEST_REVOCATION')
    cancel.next_poll=0
    with pytest.raises(PlanError, match='MOCK_ISOLATED_REVOCATION_REQUESTED'): cancel.is_set()


def test_running_fixture_revocation(root, monkeypatch):
    op(root,'REGISTER')
    real = subprocess.Popen
    children=[]
    def launch(*a,**k):
        child=real([sys.executable,'-I','-S','-B','-c','import time; time.sleep(5)'],**k)
        children.append(child)
        op(root,'REQUEST_REVOCATION')
        return child
    monkeypatch.setattr(isolated.subprocess,'Popen',launch)
    with pytest.raises(PlanError, match='MOCK_ISOLATED_REVOCATION_REQUESTED'):
        isolated.execute_isolated(root, threading.Event())
    assert len(children)==1 and children[0].poll() is not None
    assert requested(root)
    assert review.review(root)['status']=='REVIEW_REQUIRED'


def test_revocation_between_last_poll_and_finish(root, monkeypatch):
    op(root,'REGISTER')
    def trial(*a):
        op(root,'REQUEST_REVOCATION')
        return isolated.fixed_audit(),{}
    monkeypatch.setattr(isolated,'_trial',trial)
    with pytest.raises(PlanError, match='TERMINAL_UNCERTAIN'):
        isolated.execute_isolated(root,threading.Event())
    assert requested(root)


def test_revocation_no_relaunch(root, monkeypatch):
    claimed(root)
    op(root,'REQUEST_REVOCATION')
    monkeypatch.setattr(isolated,'_trial',lambda *a:pytest.fail('unexpected launch'))
    with pytest.raises(PlanError,match='LEDGER_STATE_DENIED'):
        isolated.execute_isolated(root,threading.Event())
