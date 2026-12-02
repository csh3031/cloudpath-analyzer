"""Coherent read-only review of a fixed synthetic run under cooperative locks.

Never claims process death or grants cleanup, reissue, or live execution.
Existing private Linux root only; not protection against hostile same-UID actors.
"""
import os
from scripts import collector_mock_run_lock as lock
from scripts import collector_mock_ledger as ledger
from scripts import collector_mock_recovery as recovery
from scripts.collector_mock_store import _open_root


def _identity(s):
    return s.st_dev, s.st_ino


def _result(status, state=None, workspace=None, groups=None, files=None):
    return dict(schema='cloudpath-mock-recovery-review-v1', status=status,
                ledger_state=state, workspace=workspace, groups=groups, files=files,
                scope='COOPERATING_SAME_ROOT_ONLY', read_only=True,
                process_liveness='NOT_VERIFIED', cleanup_authorized=False,
                cleanup_performed=False, approval_reissued=False,
                actual_dispatch=False, live_admission='DENIED', product_gate='OPEN')


def review(root):
    """Hold the existing run lock and a shared ledger lock through one snapshot.

    Busy, missing, unsafe and changed paths fail closed, without partial facts.
    This is an observation, not permission to act on files after the locks release.
    """
    d = fd = check = sub = None
    try:
        lock._check_platform()
        d = _open_root(root)
        try:
            fd = lock._open(d, False)
        except FileNotFoundError:
            return _result('LOCK_ABSENT_NOT_VERIFIED')
        try:
            lock.fcntl.flock(fd, lock.fcntl.LOCK_EX | lock.fcntl.LOCK_NB)
        except BlockingIOError:
            return _result('ACTIVE_COOPERATING_OWNER')
        try:
            lock.fcntl.flock(d, lock.fcntl.LOCK_SH | lock.fcntl.LOCK_NB)
        except BlockingIOError:
            return _result('LEDGER_BUSY_NOT_VERIFIED')
        _, receipt, _, key = ledger._context(*recovery.context())
        events = ledger._load(d, key, receipt)
        state = events[-1]['state'] if events else 'UNREGISTERED'
        groups = files = None
        try:
            sub = recovery._directory(d, recovery.NAME)
        except FileNotFoundError:
            workspace = 'ABSENT'
        else:
            groups, files = recovery._inventory(sub)
            workspace = 'RETAINED_SYNTHETIC_SHAPE'
        check = _open_root(root)
        if (_identity(os.fstat(d)) != _identity(os.fstat(check)) or
            _identity(os.fstat(fd)) != _identity(os.stat(lock.NAME, dir_fd=d, follow_symlinks=False))):
            return _result('REVIEW_NOT_VERIFIED')
        if sub is not None and _identity(os.fstat(sub)) != _identity(os.stat(recovery.NAME,dir_fd=d,follow_symlinks=False)):
            return _result('REVIEW_NOT_VERIFIED')
        if sub is None:
            try:
                os.stat(recovery.NAME, dir_fd=d, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                return _result('REVIEW_NOT_VERIFIED')
        status = ('REVIEW_REQUIRED' if state in ('CLAIMED','REVOCATION_REQUESTED') or workspace != 'ABSENT'
                  else 'NO_RESIDUAL_OBSERVED')
        return _result(status,state,workspace,groups,files)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        return _result('REVIEW_NOT_VERIFIED')
    finally:
        for handle in (sub, check, fd, d):
            if handle is not None:
                os.close(handle)
