"""Synthetic workspace ownership and read-only interruption review.

A residual directory is quarantined logically: never automatically removed,
reused or treated as proof that an interrupted process is dead. No live data.
"""
import os
import stat
import tempfile
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from scripts.collector_mock_store import _open_root, _verify_dir, _dirflags
from scripts.collector_mock_ledger import transition
from scripts.collector_mock_supervisor import context
from scripts.collector_plan import PlanError

NAME = 'cp-isolated-mock-workspace-v1'
_GROUPS = {'allowed', 'outside'}
_FILES = {'read.bin', 'write.bin'}
_ROOT = ContextVar('synthetic_workspace_root', default=None)


@contextmanager
def bind(root):
    token = _ROOT.set(Path(root))
    try:
        yield
    finally:
        _ROOT.reset(token)


def _entries(fd, allowed):
    result = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name not in allowed:
                raise PlanError('MOCK_WORKSPACE_UNEXPECTED_ENTRY')
            result.add(entry.name)
    return result


def _directory(fd, name):
    sub = os.open(name, _dirflags(), dir_fd=fd)
    try:
        _verify_dir(sub)
    except BaseException:
        os.close(sub)
        raise
    return sub


def _inventory(fd):
    groups = _entries(fd, _GROUPS)
    count = 0
    for group in groups:
        sub = _directory(fd, group)
        try:
            for name in _entries(sub, _FILES):
                s = os.stat(name, dir_fd=sub, follow_symlinks=False)
                if not (stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and
                        stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1 and s.st_size == 1):
                    raise PlanError('MOCK_WORKSPACE_UNSAFE_ENTRY')
                count += 1
        finally:
            os.close(sub)
    return len(groups), count


def _clear_known(fd):
    # Only reached after the fixed worker was reaped and the trial succeeded.
    # Validate the complete inventory before deleting any entry. Same-UID
    # concurrent modification is outside this cooperative trust boundary.
    if _inventory(fd) != (2, 4):
        raise PlanError('MOCK_WORKSPACE_INCOMPLETE')
    for group in sorted(_GROUPS):
        sub = _directory(fd, group)
        try:
            for name in sorted(_FILES):
                os.unlink(name, dir_fd=sub)
            os.fsync(sub)
        finally:
            os.close(sub)
        os.rmdir(group, dir_fd=fd)
    os.fsync(fd)


@contextmanager
def workspace():
    root = _ROOT.get()
    if root is None:  # legacy fixed QA control only
        with tempfile.TemporaryDirectory(prefix='cp-isolated-mock-', dir='/tmp') as tmp:
            yield Path(tmp)
        return
    fd = _open_root(root)
    sub = None
    try:
        os.mkdir(NAME, mode=0o700, dir_fd=fd)  # no reuse or overwrite
        os.fsync(fd)
        sub = _directory(fd, NAME)
        yield root / NAME
        _clear_known(sub)
        os.rmdir(NAME, dir_fd=fd)
        os.fsync(fd)
    except BaseException:
        # Retain residuals on interruption or uncertain cleanup; no broad deletion.
        raise
    finally:
        if sub is not None:
            os.close(sub)
        os.close(fd)


def review(root):
    """Read-only snapshot, not process liveness or a recovery authorization."""
    state = transition(root, *context(), 1002, 'INSPECT')['state']
    fd = _open_root(root)
    groups = count = None
    try:
        try:
            sub = _directory(fd, NAME)
        except FileNotFoundError:
            residual = 'ABSENT'
        except (OSError, ValueError, RuntimeError):
            residual = 'UNSAFE_OR_UNREADABLE'
        else:
            try:
                groups, count = _inventory(sub)
                residual = 'RETAINED_SYNTHETIC_SHAPE'
            except (OSError, ValueError, RuntimeError):
                residual = 'UNSAFE_OR_UNREADABLE'
            finally:
                os.close(sub)
    finally:
        os.close(fd)
    status = ('REVIEW_REQUIRED' if state in ('CLAIMED','REVOCATION_REQUESTED') or residual != 'ABSENT'
              else 'NO_RESIDUAL_OBSERVED')
    return dict(schema='cloudpath-mock-recovery-v1',status=status,ledger_state=state,
                workspace=residual,groups=groups,files=count,read_only=True,
                cleanup_performed=False,process_liveness='NOT_VERIFIED',
                approval_reissued=False,actual_dispatch=False,live_admission='DENIED',product_gate='OPEN')
