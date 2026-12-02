"""Cooperative synthetic execution ownership; not proof of child liveness.

The persistent lock file must not be removed or replaced. A lock is scoped to
one trusted local root/inode, not hostile same-UID processes or other roots.
"""
import os
import stat
from contextlib import contextmanager
try:
    import fcntl
except ImportError:
    fcntl = None
from scripts.collector_mock_store import _open_root, _platform
from scripts.collector_plan import PlanError

NAME = 'cp-synthetic-run-lock-v1'


def _open(root_fd, create):
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    if create:
        try:
            fd = os.open(NAME, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=root_fd)
        except FileExistsError:
            fd = os.open(NAME, flags, dir_fd=root_fd)
        else:
            try:
                os.fsync(fd)
                os.fsync(root_fd)
            except BaseException:
                os.close(fd)
                raise
    else:
        fd = os.open(NAME, flags, dir_fd=root_fd)
    try:
        s = os.fstat(fd)
        p = os.stat(NAME, dir_fd=root_fd, follow_symlinks=False)
        if not (stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and
                stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1 and
                s.st_size == 0 and (s.st_dev, s.st_ino) == (p.st_dev, p.st_ino)):
            raise PlanError('MOCK_RUN_LOCK_UNSAFE')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_platform():
    _platform()
    if fcntl is None:
        raise PlanError('MOCK_RUN_LOCK_UNSUPPORTED')


@contextmanager
def own(root):
    """Hold across claim, trial, cleanup and terminal write; never unlink."""
    _check_platform()
    d = _open_root(root)
    fd = None
    try:
        try:
            fd = _open(d, True)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PlanError('MOCK_RUN_LOCK_BUSY') from None
        except OSError:
            raise PlanError('MOCK_RUN_LOCK_UNSAFE') from None
        yield
    finally:
        if fd is not None:
            os.close(fd)
        os.close(d)


def observe(root):
    """Non-mutating snapshot; free or absent is NOT proof of process death."""
    _check_platform()
    d = _open_root(root)
    fd = None
    try:
        try:
            fd = _open(d, False)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except FileNotFoundError:
            state = 'NO_LOCK_FILE'
        except BlockingIOError:
            state = 'COOPERATING_OWNER_OBSERVED'
        except (OSError, PlanError):
            state = 'LOCK_NOT_VERIFIED'
        else:
            state = 'LOCK_FREE_AT_OBSERVATION'
    finally:
        if fd is not None:
            os.close(fd)
        os.close(d)
    return dict(schema='cloudpath-mock-run-lock-v1',lock_state=state,
                scope='COOPERATING_SAME_ROOT_ONLY',process_liveness='NOT_VERIFIED',
                cleanup_authorized=False,approval_reissued=False,
                actual_dispatch=False,live_admission='DENIED',product_gate='OPEN')
